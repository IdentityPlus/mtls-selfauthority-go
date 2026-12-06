/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package selfauthority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Store keys. A cached profile is under the decimal serial number of its certificate; the rest
// under idp: keys. The same keys as libj, plus the per-certificate invalidation.
const (
	global_invalidation_key = "idp:store-invalidation"
	invalidation_prefix     = "idp:invalidation/" // + serial: per-certificate invalidation time
	claim_prefix            = "idp:revalidation/" // + serial: a background refresh in progress
	intent_prefix           = "idp:intent/"       // + hash of session and intent value

	claim_ttl  = 2 * time.Minute  // longer than the HTTP timeout, so a crashed worker's claim expires
	intent_ttl = 10 * time.Minute // intents expire after ten minutes
	forever    = 100 * 365 * 24 * time.Hour
)

// ------------------------------------------------------------------ validation

// Identity_profile returns the identity behind a client certificate, by serial number, as this
// service sees it. Check its Outcome. Served from the store when possible:
//
//   - hot (younger than the risk window, or final, and not invalidated): from the store;
//   - warm (privileged and younger than the async window): from the store, and refreshed in the
//     background, once across the workers sharing the store;
//   - otherwise: fetched from Identity Plus. If the broker is unavailable (no response or 5xx), a
//     privileged profile that is still stored and not invalidated is served instead.
//
// Any other failure is an error: the caller must refuse the client (fail closed).
func (p *Perimeter) Identity_profile(ctx context.Context, serial_number *big.Int) (*Identity_Profile, error) {
	if serial_number == nil || serial_number.Sign() < 0 {
		return nil, errors.New("invalid certificate serial number")
	}

	now := p.now().UnixMilli()
	reference := serial_number.String()

	backup, cutoff, usable := p.cached(ctx, reference)

	if usable && backup != nil && backup.Is_hot(now, p.windows.Risk_window.Milliseconds(), cutoff) {
		return backup.Profile, nil
	}

	if usable && backup != nil && backup.Is_warm(now, p.windows.Async_window.Milliseconds(), cutoff) {
		p.refresh_in_background(reference)
		return backup.Profile, nil
	}

	fresh, err := p.fetch_profile(ctx, reference, false)
	if err != nil {
		if Is_outage(err) && usable && backup != nil && backup.Is_outage_fallback(cutoff) {
			slog.Warn("Broker unavailable, serving the cached profile", "broker", p.selfauthority.Broker(), "certificate", reference, "error", err)
			return backup.Profile, nil
		}
		return nil, err
	}

	p.cache(ctx, reference, fresh, now)
	return fresh, nil
}

// Identity_profile_of returns the identity behind a client certificate, as this service sees it;
// see Identity_profile. For Go servers: pass r.TLS.PeerCertificates[0].
func (p *Perimeter) Identity_profile_of(ctx context.Context, certificate *x509.Certificate) (*Identity_Profile, error) {
	if certificate == nil {
		return nil, errors.New("no client certificate")
	}
	return p.Identity_profile(ctx, certificate.SerialNumber)
}

// Fresh_identity_profile asks Identity Plus for the profile now, whatever the store holds, and
// caches the answer as Identity_profile would. For an explicit check (an administrator's
// "validate now", or measuring the round trip), not for serving requests: it never falls back
// to the cache, so an outage is an error.
func (p *Perimeter) Fresh_identity_profile(ctx context.Context, serial_number *big.Int) (*Identity_Profile, error) {
	if serial_number == nil || serial_number.Sign() < 0 {
		return nil, errors.New("invalid certificate serial number")
	}

	now := p.now().UnixMilli()
	reference := serial_number.String()

	fresh, err := p.fetch_profile(ctx, reference, false)
	if err != nil {
		return nil, err
	}

	p.cache(ctx, reference, fresh, now)
	return fresh, nil
}

// Fresh_identity_profile_of is Fresh_identity_profile for a client certificate.
func (p *Perimeter) Fresh_identity_profile_of(ctx context.Context, certificate *x509.Certificate) (*Identity_Profile, error) {
	if certificate == nil {
		return nil, errors.New("no client certificate")
	}
	return p.Fresh_identity_profile(ctx, certificate.SerialNumber)
}

// ------------------------------------------------------------------ fetch statistics

// Fetch_Event describes one call the Perimeter made to Identity Plus for a profile: a
// validation that was not answered from the store, a background refresh, or a consumed intent.
// Answers from the store are not calls and are never reported.
type Fetch_Event struct {
	Duration   time.Duration // the round trip, including reading the answer
	Background bool          // a background refresh (warm window): no request waited for it
	Err        error         // nil if Identity Plus answered with a profile
}

// On_fetch adds a listener, told about every call to Identity Plus for a profile; for
// statistics, such as the latency of validations. Listeners run on the goroutine that made the
// call, after it returns, so they must be quick; a listener that panics is logged and ignored.
func (p *Perimeter) On_fetch(listener func(Fetch_Event)) {
	if listener == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fetch_listeners = append(p.fetch_listeners, listener)
}

// notify_fetch tells the fetch listeners about a call.
func (p *Perimeter) notify_fetch(event Fetch_Event) {
	p.mu.Lock()
	listeners := p.fetch_listeners
	p.mu.Unlock()

	for _, listener := range listeners {
		func() {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("Fetch listener panicked", "panic", r)
				}
			}()
			listener(event)
		}()
	}
}

// Invalidate makes the cached profile of one certificate stale: it is fetched again on its next
// use, on every worker sharing the store.
func (p *Perimeter) Invalidate(ctx context.Context, serial_number *big.Int) error {
	now := p.now().UnixMilli()
	return p.store.Put(ctx, invalidation_prefix+serial_number.String(), strconv.FormatInt(now, 10), p.windows.Retention)
}

// Invalidate_all makes every cached profile stale, on every worker sharing the store.
func (p *Perimeter) Invalidate_all(ctx context.Context) error {
	now := p.now().UnixMilli()
	return p.store.Put(ctx, global_invalidation_key, strconv.FormatInt(now, 10), forever)
}

// ------------------------------------------------------------------ local accounts

// Bind binds a local account (as this service identifies it, in canonical form) to the identity
// behind a client certificate. The returned profile replaces the cached one. Check its Outcome:
// ER_ outcomes come back as profiles too.
func (p *Perimeter) Bind(ctx context.Context, local_id string, serial_number *big.Int) (*Identity_Profile, error) {
	started := p.now().UnixMilli()

	response, err := p.selfauthority.Mtls_http_call(ctx, http.MethodPost, p.Endpoint()+"/perimeter/identity/"+segment(serial_number.String())+"/bind/"+segment(local_id), nil, nil)
	if err != nil {
		return nil, err
	}
	profile, err := parse_profile(response)
	if err != nil {
		return nil, err
	}

	p.cache(ctx, serial_number.String(), profile, started)
	return profile, nil
}

// Unbind removes the binding of a local account. The returned profile replaces the cached one;
// if it names no certificate, every cached profile is invalidated instead. Check its Outcome:
// ER_0005 means the account was never bound.
func (p *Perimeter) Unbind(ctx context.Context, local_id string) (*Identity_Profile, error) {
	started := p.now().UnixMilli()

	response, err := p.selfauthority.Mtls_http_call(ctx, http.MethodDelete, p.Endpoint()+"/perimeter/identity/terminate/"+segment(local_id), nil, nil)
	if err != nil {
		return nil, err
	}
	profile, err := parse_profile(response)
	if err != nil {
		return nil, err
	}

	if profile.Authorizing_certificate != nil {
		p.cache(ctx, profile.Authorizing_certificate.String(), profile, started)
	} else if profile.Outcome.Is_ok() {
		if err := p.Invalidate_all(ctx); err != nil {
			slog.Warn("Unable to invalidate the cached profiles", "error", err)
		}
	}
	return profile, nil
}

// ------------------------------------------------------------------ intents

// Intent_Type is what Identity Plus should do for the user in an intent.
type Intent_Type string

const (
	// Intent_validate: validate the certificate and return; for a certificate Identity Plus
	// reported as needing validation (PB_0003).
	Intent_validate Intent_Type = "validate"
	// Intent_discover: check whether the device has a certificate, typically because the service
	// cannot read it itself. Nothing is done if there is none.
	Intent_discover Intent_Type = "discover"
	// Intent_enroll: have this device certified, connecting it or signing up for Identity Plus if
	// necessary, under the brand of the service.
	Intent_enroll Intent_Type = "enroll"
	// Intent_bind: as enroll, and bind the local user to it.
	Intent_bind Intent_Type = "bind"
	// Intent_assume_ownership: as enroll, and bind the local user to it.
	Intent_assume_ownership Intent_Type = "assume_ownership"
	// Intent_befriend: establish a relationship with another person.
	Intent_befriend Intent_Type = "befriend"
	// Intent_contract: establish a relationship with an organization.
	Intent_contract Intent_Type = "contract"
)

// Intent_response_parameter is the query parameter that carries the intent value when Identity Plus
// redirects the user back to the service.
const Intent_response_parameter = "identity-plus-intent"

// Intent_Reference is an intent created at Identity Plus.
type Intent_Reference struct {
	Outcome   Outcome `json:"outcome,omitempty"`
	Value     string  `json:"value"`
	Subdomain string  `json:"subdomain,omitempty"`
}

// Redirect_url returns the URL to send the user to, for Identity Plus to handle the intent.
func (i *Intent_Reference) Redirect_url(broker string) string {
	subdomain := i.Subdomain
	if subdomain == "" {
		subdomain = "selfauthority"
	}
	return "https://" + subdomain + "." + broker + "/" + i.Value
}

// Create_intent starts an intent, for setups where the service cannot see the client
// certificate itself (for example behind a proxy without mutual TLS). Redirect the user to the
// returned URL; Identity Plus identifies them (asking them to enroll the device if the service
// requires it) and redirects back to the URL configured for the service, with the intent value
// in the Intent_response_parameter query parameter. Then call Consume_intent.
//
// The intent is bound to session_id, so only the session that started it can consume it: this
// prevents login CSRF, where an attacker's intent is fed to a victim's session. Use the web
// session ID, and make sure that the session exists before the redirect, that its ID does not
// change until the intent is consumed, and that its cookie is not SameSite=Strict (the browser
// would not send it on the way back from Identity Plus). Intents expire after ten minutes.
//
// strict_mtls: the service reaches the user's session through the client certificate itself,
// so Identity Plus does not need to return an intent reference.
func (p *Perimeter) Create_intent(ctx context.Context, session_id string, intent_type Intent_Type, strict_mtls bool) (string, error) {
	if strings.TrimSpace(session_id) == "" {
		return "", errors.New("intents must be bound to a session")
	}

	mode := ""
	if strict_mtls {
		mode = "&mode=mtls"
	}
	response, err := p.selfauthority.Mtls_http_call(ctx, http.MethodPost, p.Endpoint()+"/perimeter/intent?type="+segment(string(intent_type))+mode, nil, nil)
	if err != nil {
		return "", err
	}
	if !response.Is_success() {
		return "", new_error("Unable to create the intent", response.Status, string(response.Body), nil)
	}

	var intent Intent_Reference
	if err := json.Unmarshal(response.Body, &intent); err != nil || intent.Value == "" {
		return "", new_error("Unreadable intent response", response.Status, "", err)
	}

	stored, _ := json.Marshal(intent)
	if err := p.store.Put(ctx, intent_key(session_id, intent.Value), string(stored), intent_ttl); err != nil {
		return "", fmt.Errorf("unable to store the intent: %w", err) // without it the intent could never be consumed
	}

	return intent.Redirect_url(p.selfauthority.Broker()), nil
}

// Consume_intent completes an intent when the user comes back from Identity Plus, with the value
// of the Intent_response_parameter query parameter. The intent can be consumed once, only by the
// session that created it, and only before it expires; then the identity it established is
// fetched from Identity Plus, and cached under its certificate's serial number, never under the
// intent. An expired, used or foreign intent is a Selfauthority_Error with status 404.
func (p *Perimeter) Consume_intent(ctx context.Context, session_id string, intent_value string) (*Identity_Profile, error) {
	if strings.TrimSpace(session_id) == "" {
		return nil, errors.New("intents must be bound to a session")
	}

	stored, found, err := p.store.Consume(ctx, intent_key(session_id, intent_value))
	if err != nil {
		return nil, fmt.Errorf("unable to read the intent: %w", err)
	}

	var intent Intent_Reference
	if !found || json.Unmarshal([]byte(stored), &intent) != nil || intent.Value != intent_value {
		return nil, new_error("Intent expired or never issued", http.StatusNotFound, "", nil)
	}

	started := p.now().UnixMilli()
	profile, err := p.fetch_profile(ctx, intent.Value, false) // never through the cache: never cached under the intent
	if err != nil {
		return nil, err
	}

	if profile.Authorizing_certificate != nil {
		p.cache(ctx, profile.Authorizing_certificate.String(), profile, started)
	}
	return profile, nil
}

// Endpoint returns the base URL of the perimeter v2 API: https://perimeter.<broker>/api/rest/v2.
func (p *Perimeter) Endpoint() string {
	return "https://perimeter." + p.selfauthority.Broker() + "/api/rest/" + Api_version
}

// ------------------------------------------------------------------ internals

// cached reads the entry and the invalidation cutoff (the later of the global and the
// certificate's own invalidation). usable is false when the invalidations cannot be read: the
// cache cannot be trusted for this request, and the profile is fetched.
func (p *Perimeter) cached(ctx context.Context, reference string) (backup *Backup_Identity_Profile, cutoff int64, usable bool) {
	global, err := p.read_time(ctx, global_invalidation_key)
	if err != nil {
		slog.Warn("Unable to read the invalidations, bypassing the cache", "error", err)
		return nil, 0, false
	}
	own, err := p.read_time(ctx, invalidation_prefix+reference)
	if err != nil {
		slog.Warn("Unable to read the invalidations, bypassing the cache", "error", err)
		return nil, 0, false
	}

	record, found, err := p.store.Get(ctx, reference)
	if err != nil {
		slog.Warn("Unable to read the cached profile", "certificate", reference, "error", err)
		return nil, max(global, own), true // a miss: fetch, but an outage cannot fall back
	}
	if !found {
		return nil, max(global, own), true
	}

	var entry Backup_Identity_Profile
	if err := json.Unmarshal([]byte(record), &entry); err != nil || entry.Profile == nil {
		slog.Warn("Unreadable cached profile, ignored", "certificate", reference, "error", err)
		return nil, max(global, own), true
	}

	return &entry, max(global, own), true
}

// read_time reads an invalidation time; 0 if there is none.
func (p *Perimeter) read_time(ctx context.Context, key string) (int64, error) {
	value, found, err := p.store.Get(ctx, key)
	if err != nil || !found {
		return 0, err
	}
	t, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unreadable invalidation time under %s: %w", key, err)
	}
	return t, nil
}

// cache stores a profile if it is cachable (OK and problem outcomes): privileged and final
// profiles until retention, the others for the risk window. received_at is when the fetch
// started, so a profile is never newer than what Identity Plus knew when it was asked.
func (p *Perimeter) cache(ctx context.Context, reference string, profile *Identity_Profile, received_at int64) {
	if !profile.Is_cachable() {
		return
	}

	ttl := p.windows.Risk_window
	if profile.Is_privileged() || profile.Is_terminal() {
		ttl = p.windows.Retention
	}

	record, err := json.Marshal(Backup_Identity_Profile{Profile: profile, Received_at: received_at})
	if err == nil {
		err = p.store.Put(ctx, reference, string(record), ttl)
	}
	if err != nil {
		slog.Warn("Unable to cache the profile", "certificate", reference, "error", err)
	}
}

// refresh_in_background fetches a warm profile again on a goroutine of its own, if no other
// request or worker is already doing it (the claim), and caches it. The request that triggered
// it is not delayed, and its cancellation does not stop the refresh.
func (p *Perimeter) refresh_in_background(reference string) {
	ctx, cancel := context.WithTimeout(context.Background(), http_timeout)

	claimed, err := p.store.Put_if_absent(ctx, claim_prefix+reference, "", claim_ttl)
	if err != nil || !claimed {
		cancel()
		return
	}

	go func() {
		defer cancel()
		defer func() { // released whatever happens
			if _, _, err := p.store.Consume(context.Background(), claim_prefix+reference); err != nil {
				slog.Debug("Unable to release the refresh claim; it expires on its own", "certificate", reference, "error", err)
			}
		}()

		started := p.now().UnixMilli()
		profile, err := p.fetch_profile(ctx, reference, true)
		if err != nil {
			slog.Warn("Background profile refresh failed", "certificate", reference, "error", err)
			return
		}
		p.cache(ctx, reference, profile, started)
	}()
}

// fetch_profile asks Identity Plus for a profile, by certificate serial number or intent value,
// and tells the fetch listeners.
func (p *Perimeter) fetch_profile(ctx context.Context, serial_or_intent string, background bool) (*Identity_Profile, error) {
	started := time.Now()

	profile, err := p.request_profile(ctx, serial_or_intent)

	p.notify_fetch(Fetch_Event{Duration: time.Since(started), Background: background, Err: err})
	return profile, err
}

// request_profile makes the profile call.
func (p *Perimeter) request_profile(ctx context.Context, serial_or_intent string) (*Identity_Profile, error) {
	response, err := p.selfauthority.Mtls_http_call(ctx, http.MethodGet, p.Endpoint()+"/perimeter/identity/"+segment(serial_or_intent)+"/profile", nil, nil)
	if err != nil {
		return nil, err
	}
	return parse_profile(response)
}

// parse_profile reads the profile in a response. Server errors (5xx) and unreadable bodies are
// errors, never carrying the body (a profile may hold user_secret). ER_ outcomes are returned as
// profiles, whatever the status.
func parse_profile(response *HTTP_Response) (*Identity_Profile, error) {
	if response.Status/100 == 5 {
		return nil, new_error("Broker error", response.Status, "", nil)
	}

	var profile Identity_Profile
	if err := json.Unmarshal(response.Body, &profile); err != nil {
		return nil, new_error("Unreadable profile response", response.Status, "", err)
	}
	if profile.Outcome == "" {
		return nil, new_error("Profile response without an outcome", response.Status, "", nil)
	}
	return &profile, nil
}

// intent_key is the store key of a pending intent: bound to the session that created it
// (against login CSRF), and hashed, so the store never holds session IDs.
func intent_key(session_id string, intent_value string) string {
	sum := sha256.Sum256([]byte(session_id + "\n" + intent_value))
	return intent_prefix + base64.RawURLEncoding.EncodeToString(sum[:])
}

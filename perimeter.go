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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Perimeter is the service side: it acts through an agent (Selfauthority) of the service.
//
//   - Client validation: the identity behind a client certificate, as this service sees it
//     (Identity_profile), cached in a Perimeter_KV_Store; intents, for clients the service
//     cannot see directly (Create_intent, Consume_intent); binding local accounts (Bind, Unbind).
//   - The service ID (the certificate of the service endpoint, for example the load balancer)
//     and the trust chain (the authorities that issue client IDs, which the service needs to
//     accept them).
//
// One Perimeter per service, on that service's own agent: Identity Plus answers in the context of
// the service asking, so profiles (with their local accounts and roles) are per service. A
// gateway in front of several services holds one Perimeter per service.
//
// The service ID is issued with the agent ID; rotate it from a single agent of the service.
// A Perimeter is safe for use by several goroutines.
type Perimeter struct {
	selfauthority  *Selfauthority
	service_wallet MTLS_Service_ID_Wallet
	store          Perimeter_KV_Store
	windows        Cache_Windows
	now            func() time.Time // the clock; replaced in tests

	mu               sync.Mutex // guards service_rotation and fetch_listeners
	service_rotation *rotation_task
	fetch_listeners  []func(Fetch_Event)
}

// New_perimeter returns the perimeter of the agent's service.
//
// service_wallet keeps the service ID and the trust chain; nil if this worker does not manage
// them. store keeps cached profiles, invalidations and intents; nil for a new in-memory store,
// private to this Perimeter. A store shared between services must keep their keys apart (see
// Perimeter_KV_Store). windows govern the cache; zero fields take Default_cache_windows.
func New_perimeter(agent *Selfauthority, service_wallet MTLS_Service_ID_Wallet, store Perimeter_KV_Store, windows Cache_Windows) (*Perimeter, error) {
	if agent == nil {
		return nil, errors.New("the perimeter needs an agent")
	}
	if store == nil {
		store = New_mem_perimeter_kv_store()
	}
	return &Perimeter{
		selfauthority:  agent,
		service_wallet: service_wallet,
		store:          store,
		windows:        windows.with_defaults(),
		now:            time.Now,
	}, nil
}

// Windows returns the cache windows in use.
func (p *Perimeter) Windows() Cache_Windows {
	return p.windows
}

// ------------------------------------------------------------------ service ID

// Issue_service_identity issues a new service ID, whether one is due or not; same as
// Renew_service_identity.
func (p *Perimeter) Issue_service_identity(ctx context.Context) (*MTLS_ID, error) {
	return p.service_identity(ctx, "issue")
}

// Renew_service_identity renews the service ID now, whether it is due or not, and saves it
// to the service wallet. Returns nil and no error if Identity Plus did not issue one.
func (p *Perimeter) Renew_service_identity(ctx context.Context) (*MTLS_ID, error) {
	return p.service_identity(ctx, "renew")
}

// Update_service_identity renews the service ID only if Identity Plus considers it due, and saves
// it to the service wallet. Returns nil and no error if no renewal was needed.
func (p *Perimeter) Update_service_identity(ctx context.Context) (*MTLS_ID, error) {
	return p.service_identity(ctx, "update")
}

// Revoke_service_identity revokes the ID of the service domain: "" or "this" for the agent's
// own service, or the domain of a service it has administrative rights on. Returns the
// response body.
func (p *Perimeter) Revoke_service_identity(ctx context.Context, domain string) (string, error) {
	if domain = strings.TrimSpace(domain); domain == "" {
		domain = "this"
	}
	return p.selfauthority.raw_call(ctx, http.MethodPost, "/service/"+segment(domain)+"/identity/revoke", "Unable to revoke the service ID of "+domain)
}

// Get_trust_chain downloads the trust chain, checks that it holds certificates, and saves it
// to the service wallet. Returns it, PEM encoded.
func (p *Perimeter) Get_trust_chain(ctx context.Context) (string, error) {
	if p.service_wallet == nil {
		return "", errors.New("no service wallet configured")
	}
	return p.selfauthority.Save_trust_chain(ctx, p.service_wallet)
}

// Save_trust_chain downloads the trust chain (the authorities that issue client IDs), checks
// that it holds certificates, and saves it to the wallet. Returns it, PEM encoded. For a
// service the agent manages; Perimeter.Get_trust_chain does the same for its own service.
func (s *Selfauthority) Save_trust_chain(ctx context.Context, wallet MTLS_Service_ID_Wallet) (string, error) {
	if wallet == nil {
		return "", errors.New("the service wallet must be specified")
	}

	response, err := s.Mtls_http_call(ctx, http.MethodGet, s.Endpoint()+"/service/this/trust-chain", nil, nil)
	if err != nil {
		return "", err
	}
	if !response.Is_success() {
		return "", new_error("Unable to download the trust chain", response.Status, string(response.Body), nil)
	}

	chain := string(response.Body)
	count, err := count_certificates(chain)
	if err != nil {
		return "", new_error("The trust chain is not valid", response.Status, "", err)
	}

	if err := wallet.Save_trust_chain(chain); err != nil {
		return "", fmt.Errorf("unable to save the trust chain: %w", err)
	}

	slog.Debug("Saved the trust chain", "certificates", count)
	return chain, nil
}

// ------------------------------------------------------------------ automatic rotation

// Enable_autorotation calls Update_service_identity every `every`, until disabled. Requires the
// agent's automatic rotation (Selfauthority.Enable_autorotation) and stops when it is disabled.
// Does nothing if already enabled.
func (p *Perimeter) Enable_autorotation(every time.Duration) error {
	if p.service_wallet == nil {
		return errors.New("no service wallet configured")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.service_rotation != nil && !p.service_rotation.stopped() { // stopped: cancelled with the agent's rotation
		return nil
	}

	task, err := p.selfauthority.schedule_dependent_rotation(every, "service", func(ctx context.Context) error {
		_, err := p.Update_service_identity(ctx)
		return err
	})
	if err != nil {
		return err
	}
	p.service_rotation = task
	return nil
}

// Disable_autorotation stops the automatic rotation of the service ID; the agent's continues.
func (p *Perimeter) Disable_autorotation() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.service_rotation != nil {
		p.service_rotation.cancel()
		p.service_rotation = nil
	}
}

// Is_autorotating reports whether the service ID is rotated automatically.
func (p *Perimeter) Is_autorotating() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.service_rotation != nil && !p.service_rotation.stopped()
}

// ------------------------------------------------------------------ internals

// service_identity asks Identity Plus for this agent's own service ID ("issue", "renew" or
// "update") and saves it to the service wallet.
func (p *Perimeter) service_identity(ctx context.Context, verb string) (*MTLS_ID, error) {
	if p.service_wallet == nil {
		return nil, errors.New("no service wallet configured")
	}
	return p.selfauthority.service_identity(ctx, "this", verb, p.service_wallet)
}

// service_identity asks Identity Plus for the ID of a service ("this", or a managed domain) and,
// if one is issued, saves it to the wallet, then notifies the rotation listeners. A 2xx
// response without an ID means nothing was due; any other status is an error.
func (s *Selfauthority) service_identity(ctx context.Context, domain string, verb string, wallet MTLS_ID_Wallet) (*MTLS_ID, error) {
	var id *MTLS_ID
	var err error

	s.rotating(func() { // never overlaps another rotation
		var response *HTTP_Response
		response, err = s.Mtls_http_call(ctx, http.MethodPost, s.Endpoint()+"/service/"+segment(domain)+"/identity/"+segment(verb)+"?format=json", nil, nil)
		if err != nil {
			return
		}

		if id, err = decode_mtls_id(response); err != nil {
			return
		}

		if !id.Issued() {
			if !response.Is_success() {
				id, err = nil, new_error("Service ID "+verb+" failed: "+not_issued_reason(id), response.Status, "", nil)
			}
			return
		}

		if err = wallet.Save(id); err != nil {
			id, err = nil, fmt.Errorf("unable to save the service identity %q; the previous one stays in use: %w", id.Name, err)
		}
	})

	if err != nil {
		return nil, err
	}

	// listeners are called after the rotation lock is released
	if !id.Issued() {
		slog.Info("Service ID was not rotated", "service", domain, "reason", id.Error)
		s.notify(SERVICE_NOOP, id)
		return nil, nil
	}
	s.notify(SERVICE, id)
	return id, nil
}

// Managed_service_identity issues ("issue", "renew") or updates ("update": only if due) the ID
// of a service this agent manages, named by its domain, and saves it to the wallet. The agent's
// identity must be manager or administrator of the service, or of its organization; an agent
// of a personal selfauthority can do this for the services its owner manages.
//
// For the agent's own service, when the agent belongs to it, use Perimeter instead.
// Returns nil and no error if Identity Plus did not issue an ID (update when not due).
func (s *Selfauthority) Managed_service_identity(ctx context.Context, domain string, verb string, wallet MTLS_ID_Wallet) (*MTLS_ID, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || domain == "this" {
		return nil, errors.New("the service domain must be named; for the agent's own service, use the Perimeter")
	}
	if verb != "issue" && verb != "renew" && verb != "update" {
		return nil, fmt.Errorf("unknown service identity operation %q: issue, renew or update", verb)
	}
	if wallet == nil {
		return nil, errors.New("the service wallet must be specified")
	}
	return s.service_identity(ctx, domain, verb, wallet)
}

// count_certificates returns how many certificates the PEM holds; an error if it holds none or
// one cannot be read.
func count_certificates(chain string) (int, error) {
	rest := []byte(chain)
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return 0, err
		}
		count++
	}
	if count == 0 {
		return 0, errors.New("no certificates found")
	}
	return count, nil
}

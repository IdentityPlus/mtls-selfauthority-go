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
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	plain_profile      = `{"outcome":"OK_0001_Subject_anonymous_certificate_valid","trust_score":0.75}`
	privileged_profile = `{"outcome":"OK_0001_Subject_anonymous_certificate_valid","local_user_id":"alice","service_roles":["admin"],"user_secret":"s3cr3t","authorizing_certificate":1002,"sites_frequented":123456789012345678901234567890,"trust_score":0.75,"custom":{"k":"v"}}`
	revoked_profile    = `{"outcome":"PB_0004_Revoked_Identity_Plus_anonymous_certificate","authorizing_certificate":1003}`
)

func Test_profile_hot_then_fetched_after_the_risk_window(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	p, _, clock := validating_perimeter(t, b)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		profile, err := p.Identity_profile(ctx, big.NewInt(1001))
		if err != nil || profile.Outcome != OK_0001_Subject_anonymous_certificate_valid {
			t.Fatalf("profile: %v, %v", profile, err)
		}
	}
	if f.fetched("1001") != 1 {
		t.Fatalf("hot: one fetch, got %d", f.fetched("1001"))
	}

	clock.advance(6 * time.Minute) // past the risk window; not privileged, so not warm
	p.Identity_profile(ctx, big.NewInt(1001))
	if f.fetched("1001") != 2 {
		t.Fatalf("after the risk window: fetched again synchronously, got %d", f.fetched("1001"))
	}
}

func Test_warm_profile_refreshed_once_in_the_background(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1002", privileged_profile)
	p, store, clock := validating_perimeter(t, b)
	ctx := context.Background()

	if _, err := p.Identity_profile(ctx, big.NewInt(1002)); err != nil {
		t.Fatal(err)
	}
	clock.advance(10 * time.Minute) // past the risk window, within the async window: warm

	// hold the refresh at the broker, then ask many times at once
	gate := make(chan struct{})
	f.mu.Lock()
	f.gate = gate
	f.mu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			profile, err := p.Identity_profile(ctx, big.NewInt(1002))
			if err != nil || profile.Local_user_id != "alice" {
				t.Errorf("warm: served from the cache, got %v, %v", profile, err)
			}
		}()
	}
	wg.Wait() // every request answered while the refresh is still held: none waited for it

	close(gate)
	eventually(t, "the background refresh", func() bool { return f.fetched("1002") == 2 })
	eventually(t, "the claim to be released", func() bool {
		_, held, _ := store.Get(ctx, claim_prefix+"1002")
		return !held
	})
	time.Sleep(20 * time.Millisecond)
	if f.fetched("1002") != 2 {
		t.Fatalf("one refresh for twenty requests, got %d fetches", f.fetched("1002")-1)
	}
}

func Test_outage_fallback(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	f.set("1002", privileged_profile)
	p, _, clock := validating_perimeter(t, b)
	ctx := context.Background()

	p.Identity_profile(ctx, big.NewInt(1001))
	p.Identity_profile(ctx, big.NewInt(1002))

	clock.advance(3 * time.Hour) // past the async window, within retention
	f.set_down(true)

	if profile, err := p.Identity_profile(ctx, big.NewInt(1002)); err != nil || profile.Local_user_id != "alice" {
		t.Fatalf("privileged during an outage: served from the cache, got %v, %v", profile, err)
	}
	if _, err := p.Identity_profile(ctx, big.NewInt(1001)); !Is_outage(err) {
		t.Fatalf("not privileged during an outage: an outage error, got %v", err)
	}

	clock.advance(48 * time.Hour) // past retention: the store dropped it
	if _, err := p.Identity_profile(ctx, big.NewInt(1002)); !Is_outage(err) {
		t.Fatalf("past retention: nothing to fall back on, got %v", err)
	}
}

func Test_final_outcome_kept_until_invalidated(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1003", revoked_profile)
	p, _, clock := validating_perimeter(t, b)
	ctx := context.Background()

	p.Identity_profile(ctx, big.NewInt(1003))
	clock.advance(24 * time.Hour)
	profile, _ := p.Identity_profile(ctx, big.NewInt(1003))
	if !profile.Is_terminal() || f.fetched("1003") != 1 {
		t.Fatalf("a revoked certificate stays revoked: one fetch, got %d", f.fetched("1003"))
	}

	// an invalidation forces the check, for example after a race at issuance
	if err := p.Invalidate(ctx, big.NewInt(1003)); err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Millisecond)
	p.Identity_profile(ctx, big.NewInt(1003))
	if f.fetched("1003") != 2 {
		t.Fatalf("invalidated: fetched again, got %d", f.fetched("1003"))
	}
	p.Identity_profile(ctx, big.NewInt(1003))
	if f.fetched("1003") != 2 {
		t.Fatal("the refetched profile is valid again")
	}
}

func Test_invalidate_all(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	f.set("1002", privileged_profile)
	p, _, clock := validating_perimeter(t, b)
	ctx := context.Background()

	p.Identity_profile(ctx, big.NewInt(1001))
	p.Identity_profile(ctx, big.NewInt(1002))
	p.Invalidate_all(ctx)
	clock.advance(time.Millisecond)
	p.Identity_profile(ctx, big.NewInt(1001))
	p.Identity_profile(ctx, big.NewInt(1002))

	if f.fetched("1001") != 2 || f.fetched("1002") != 2 {
		t.Fatalf("everything fetched again: %d, %d", f.fetched("1001"), f.fetched("1002"))
	}
}

func Test_profile_failures(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("2001", `<html>not json</html>`)
	f.set("2002", `{"trust_score":1}`)
	f.set("2003", `{"outcome":"ER_0009_Request_Denied"}`)
	f.set("2004", `{"outcome":"PB_0099_A_code_added_later"}`)
	p, _, _ := validating_perimeter(t, b)
	ctx := context.Background()

	for _, sn := range []int64{2001, 2002} {
		_, err := p.Identity_profile(ctx, big.NewInt(sn))
		var se *Selfauthority_Error
		if !errors.As(err, &se) || Is_outage(err) || se.Body() != "" {
			t.Errorf("%d: an error that is not an outage and carries no body, got %v", sn, err)
		}
	}

	// ER_ outcomes come back as profiles, and are never cached
	for i := 0; i < 2; i++ {
		profile, err := p.Identity_profile(ctx, big.NewInt(2003))
		if err != nil || !profile.Outcome.Is_error() {
			t.Fatalf("ER outcome: %v, %v", profile, err)
		}
	}
	if f.fetched("2003") != 2 {
		t.Fatal("ER outcomes must not be cached")
	}

	// an outcome this library does not know decodes, and classifies by its prefix
	profile, err := p.Identity_profile(ctx, big.NewInt(2004))
	if err != nil || !profile.Outcome.Is_problem() || !profile.Is_terminal() || profile.Outcome.Code() != "PB_0099" {
		t.Fatalf("unknown code: %v, %v", profile, err)
	}
}

// failing_store fails every operation, as an unreachable Redis would.
type failing_store struct{}

func (failing_store) Put(context.Context, string, string, time.Duration) error {
	return errors.New("down")
}
func (failing_store) Get(context.Context, string) (string, bool, error) {
	return "", false, errors.New("down")
}
func (failing_store) Consume(context.Context, string) (string, bool, error) {
	return "", false, errors.New("down")
}
func (failing_store) Put_if_absent(context.Context, string, string, time.Duration) (bool, error) {
	return false, errors.New("down")
}

func Test_store_failure_degrades_to_the_broker(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	agent, _ := enrolled(t, b)
	p, _ := New_perimeter(agent, nil, failing_store{}, Cache_Windows{})
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		if profile, err := p.Identity_profile(ctx, big.NewInt(1001)); err != nil || profile == nil {
			t.Fatalf("validation must work without the store: %v", err)
		}
	}
	if f.fetched("1001") != 2 {
		t.Fatal("without a store, every validation asks the broker")
	}
}

func Test_bind_and_unbind(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	p, _, clock := validating_perimeter(t, b)
	ctx := context.Background()

	profile, err := p.Bind(ctx, "alice", big.NewInt(1005))
	if err != nil || profile.Local_user_id != "alice" {
		t.Fatalf("bind: %v, %v", profile, err)
	}
	cached, _ := p.Identity_profile(ctx, big.NewInt(1005))
	if cached.Local_user_id != "alice" || f.fetched("1005") != 0 {
		t.Fatal("the bound profile replaces the cached one")
	}

	profile, err = p.Unbind(ctx, "alice")
	if err != nil || profile.Outcome != OK_0101_Subject_user_disassociated {
		t.Fatalf("unbind: %v, %v", profile, err)
	}
	clock.advance(time.Millisecond)
	p.Identity_profile(ctx, big.NewInt(1005))
	if f.fetched("1005") != 1 {
		t.Fatal("an unbind that names no certificate invalidates every cached profile")
	}

	profile, err = p.Unbind(ctx, "nobody")
	if err != nil || profile.Outcome != ER_0005_Subject_user_name_was_never_associated {
		t.Fatalf("unbind of an unknown account: an ER_0005 profile, got %v, %v", profile, err)
	}
}

func Test_intents(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("intent-123", `{"outcome":"OK_0001_Subject_anonymous_certificate_valid","authorizing_certificate":777}`)
	p, store, _ := validating_perimeter(t, b)
	ctx := context.Background()

	if _, err := p.Create_intent(ctx, " ", Intent_enroll, false); err == nil {
		t.Fatal("an intent needs a session")
	}

	url, err := p.Create_intent(ctx, "session-A", Intent_enroll, false)
	if err != nil || url != "https://acme.broker.test/intent-123" {
		t.Fatalf("create: %q, %v", url, err)
	}

	// another session cannot consume it (login CSRF)
	_, err = p.Consume_intent(ctx, "session-B", "intent-123")
	var se *Selfauthority_Error
	if !errors.As(err, &se) || se.Status() != http.StatusNotFound {
		t.Fatalf("foreign session: 404, got %v", err)
	}

	profile, err := p.Consume_intent(ctx, "session-A", "intent-123")
	if err != nil || profile.Authorizing_certificate.Int64() != 777 {
		t.Fatalf("consume: %v, %v", profile, err)
	}

	// cached under the certificate, never under the intent
	if _, found, _ := store.Get(ctx, "intent-123"); found {
		t.Fatal("never cached under the intent value")
	}
	p.Identity_profile(ctx, big.NewInt(777))
	if f.fetched("777") != 0 {
		t.Fatal("the profile is cached under its certificate")
	}

	// single use
	if _, err := p.Consume_intent(ctx, "session-A", "intent-123"); !errors.As(err, &se) || se.Status() != http.StatusNotFound {
		t.Fatalf("second consume: 404, got %v", err)
	}
}

func Test_profile_of_certificate(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	p, _, _ := validating_perimeter(t, b)

	if _, err := p.Identity_profile_of(context.Background(), nil); err == nil {
		t.Fatal("no certificate")
	}
	profile, err := p.Identity_profile_of(context.Background(), &x509.Certificate{SerialNumber: big.NewInt(1001)})
	if err != nil || profile.Outcome.Code() != "OK_0001" {
		t.Fatalf("by certificate: %v, %v", profile, err)
	}
}

func Test_profile_round_trip_and_redaction(t *testing.T) {
	var profile Identity_Profile
	if err := json.Unmarshal([]byte(privileged_profile), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.Sites_frequented.String() != "123456789012345678901234567890" || profile.Trust_score != "0.75" || profile.Custom["k"] != "v" {
		t.Fatalf("decoded: %+v", profile)
	}

	// a cached entry decodes to the same profile
	encoded, _ := json.Marshal(Backup_Identity_Profile{Profile: &profile, Received_at: 42})
	var entry Backup_Identity_Profile
	if err := json.Unmarshal(encoded, &entry); err != nil || entry.Received_at != 42 {
		t.Fatal(err)
	}
	again, _ := json.Marshal(entry.Profile)
	first, _ := json.Marshal(&profile)
	if string(again) != string(first) {
		t.Fatalf("round trip:\n%s\n%s", first, again)
	}

	for _, printed := range []string{profile.String(), fmt.Sprint(profile), fmt.Sprintf("%v", &profile), fmt.Sprintf("%+v", profile), fmt.Sprintf("%#v", &profile)} {
		if strings.Contains(printed, "s3cr3t") || !strings.Contains(printed, "<redacted>") {
			t.Fatalf("user_secret must be redacted: %s", printed)
		}
	}
	if profile.User_secret != "s3cr3t" {
		t.Fatal("redaction must not change the profile")
	}
}

func Test_mem_store(t *testing.T) {
	clock := &test_clock{now: time.Now()}
	m := New_mem_perimeter_kv_store()
	m.now = clock.time
	ctx := context.Background()

	m.Put(ctx, "a", "1", time.Minute)
	if v, found, _ := m.Get(ctx, "a"); !found || v != "1" {
		t.Fatal("get")
	}

	if stored, _ := m.Put_if_absent(ctx, "a", "2", time.Minute); stored {
		t.Fatal("put_if_absent on a live key")
	}
	clock.advance(2 * time.Minute)
	if _, found, _ := m.Get(ctx, "a"); found {
		t.Fatal("expired")
	}
	if stored, _ := m.Put_if_absent(ctx, "a", "2", time.Minute); !stored {
		t.Fatal("put_if_absent on an expired key")
	}

	if v, found, _ := m.Consume(ctx, "a"); !found || v != "2" {
		t.Fatal("consume")
	}
	if _, found, _ := m.Consume(ctx, "a"); found {
		t.Fatal("consume twice")
	}

	// concurrent claims: exactly one wins
	var wins sync.WaitGroup
	won := make(chan bool, 50)
	for i := 0; i < 50; i++ {
		wins.Add(1)
		go func() {
			defer wins.Done()
			stored, _ := m.Put_if_absent(ctx, "claim", "", time.Minute)
			won <- stored
		}()
	}
	wins.Wait()
	close(won)
	count := 0
	for w := range won {
		if w {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("one claim must win, %d did", count)
	}

	// keys never read again are swept
	for i := 0; i < mem_sweep_every; i++ {
		m.Put(ctx, fmt.Sprint("k", i), "", time.Second)
	}
	clock.advance(time.Hour)
	for i := 0; i < mem_sweep_every; i++ {
		m.Put(ctx, fmt.Sprint("fresh", i), "", time.Hour)
	}
	if m.Size() > mem_sweep_every+1 {
		t.Fatalf("expired keys must be swept, %d held", m.Size())
	}
}

func Test_cache_windows_defaults(t *testing.T) {
	w := Cache_Windows{Risk_window: time.Minute}.with_defaults()
	if w.Risk_window != time.Minute || w.Async_window != 2*time.Hour || w.Retention != 48*time.Hour {
		t.Fatalf("defaults: %+v", w)
	}
}

func Test_fresh_profile_skips_the_cache_and_caches_the_answer(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	p, _, _ := validating_perimeter(t, b)
	ctx := context.Background()

	p.Identity_profile(ctx, big.NewInt(1001))
	p.Identity_profile(ctx, big.NewInt(1001))
	if f.fetched("1001") != 1 {
		t.Fatalf("hot: one fetch, got %d", f.fetched("1001"))
	}

	f.set("1001", revoked_profile)
	profile, err := p.Fresh_identity_profile(ctx, big.NewInt(1001))
	if err != nil || !profile.Is_terminal() || f.fetched("1001") != 2 {
		t.Fatalf("fresh: fetched despite the hot entry, got %v, %v, %d fetches", profile, err, f.fetched("1001"))
	}

	profile, _ = p.Identity_profile(ctx, big.NewInt(1001))
	if !profile.Is_terminal() || f.fetched("1001") != 2 {
		t.Fatalf("the fresh answer replaces the cached one, got %v, %d fetches", profile, f.fetched("1001"))
	}

	cert := &x509.Certificate{SerialNumber: big.NewInt(1001)}
	if _, err := p.Fresh_identity_profile_of(ctx, cert); err != nil || f.fetched("1001") != 3 {
		t.Fatalf("fresh by certificate: %v, %d fetches", err, f.fetched("1001"))
	}
	if _, err := p.Fresh_identity_profile_of(ctx, nil); err == nil {
		t.Fatal("no certificate: an error")
	}
}

func Test_fresh_profile_never_falls_back_during_an_outage(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1002", privileged_profile)
	p, _, _ := validating_perimeter(t, b)
	ctx := context.Background()

	p.Identity_profile(ctx, big.NewInt(1002))
	f.set_down(true)

	if _, err := p.Fresh_identity_profile(ctx, big.NewInt(1002)); !Is_outage(err) {
		t.Fatalf("fresh during an outage: an outage error, got %v", err)
	}
	if profile, err := p.Identity_profile(ctx, big.NewInt(1002)); err != nil || profile.Local_user_id != "alice" {
		t.Fatalf("the cached profile is untouched, got %v, %v", profile, err)
	}
}

func Test_fetch_listener_sees_calls_not_cache_hits(t *testing.T) {
	b := new_test_broker(t)
	f := b.add_perimeter()
	f.set("1001", plain_profile)
	f.set("1002", privileged_profile)
	p, _, clock := validating_perimeter(t, b)
	ctx := context.Background()

	var mu sync.Mutex
	var events []Fetch_Event
	p.On_fetch(func(e Fetch_Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, e)
	})
	p.On_fetch(func(Fetch_Event) { panic("a broken listener") }) // logged and ignored
	p.On_fetch(nil)                                              // ignored
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(events)
	}
	last := func() Fetch_Event {
		mu.Lock()
		defer mu.Unlock()
		return events[len(events)-1]
	}

	p.Identity_profile(ctx, big.NewInt(1001)) // a miss: one call
	p.Identity_profile(ctx, big.NewInt(1001)) // hot: no call
	if count() != 1 || last().Background || last().Err != nil || last().Duration <= 0 {
		t.Fatalf("one synchronous call, got %d events, last %+v", count(), last())
	}

	p.Fresh_identity_profile(ctx, big.NewInt(1001))
	if count() != 2 {
		t.Fatalf("a fresh profile is a call, got %d events", count())
	}

	p.Identity_profile(ctx, big.NewInt(1002))
	clock.advance(10 * time.Minute) // warm
	p.Identity_profile(ctx, big.NewInt(1002))
	eventually(t, "the background refresh to be reported", func() bool { return count() == 4 })
	if !last().Background {
		t.Fatalf("the refresh is reported as background, got %+v", last())
	}

	f.set_down(true)
	p.Fresh_identity_profile(ctx, big.NewInt(1001))
	if count() != 5 || !Is_outage(last().Err) {
		t.Fatalf("a failed call is reported with its error, got %d events, last %+v", count(), last())
	}
}

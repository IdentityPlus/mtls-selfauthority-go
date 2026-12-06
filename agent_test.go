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
	"errors"
	"net/http"
	"testing"
)

func Test_provision_enrolls_then_reuses_the_wallet(t *testing.T) {
	b := new_test_broker(t)
	dir := t.TempDir()
	wallet, _ := Agent_wallet(dir, "worker-1")

	agent, err := b.provision(wallet, "good-token")
	if err != nil {
		t.Fatal(err)
	}
	if !agent.Has_id() || agent.Mtls_id().Name != "worker-1" {
		t.Fatalf("enrolled agent: %v", agent.Mtls_id())
	}

	// a second agent on the same wallet starts with the stored ID, no token needed
	calls := 0
	again, err := Provision(context.Background(), wallet, "broker.test", []string{b.ca_file}, func() (string, error) {
		calls++
		return "", nil
	})
	if err != nil || !again.Has_id() || calls != 0 {
		t.Fatalf("reuse: has_id=%v, token calls=%d, err=%v", again != nil && again.Has_id(), calls, err)
	}
}

func Test_provision_without_token_fails(t *testing.T) {
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	_, err := Provision(context.Background(), wallet, "broker.test", nil, nil)
	if err == nil {
		t.Fatal("an empty wallet without a token must fail")
	}
}

func Test_enroll_with_bad_token(t *testing.T) {
	b := new_test_broker(t)
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")

	_, err := b.provision(wallet, "expired-token")
	var se *Selfauthority_Error
	if !errors.As(err, &se) || se.Status() != http.StatusForbidden {
		t.Fatalf("want a 403 Selfauthority_Error, got %v", err)
	}
	if id, _ := wallet.Load(); id != nil {
		t.Fatal("nothing may be saved on a failed enrollment")
	}
}

func Test_update_not_due_is_a_no_op(t *testing.T) {
	b := new_test_broker(t)
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := b.provision(wallet, "good-token")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := agent.Mtls_id().Serial_number()

	id, err := agent.Update(context.Background())
	if err != nil || id != nil {
		t.Fatalf("not due: want nil, nil; got %v, %v", id, err)
	}

	stored, _ := wallet.Load()
	after, _ := stored.Serial_number()
	if before.Cmp(after) != 0 {
		t.Fatal("the stored ID must not change on a no-op update")
	}
}

func Test_renew_presents_the_new_id(t *testing.T) {
	b := new_test_broker(t)
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := b.provision(wallet, "good-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// a call with the first ID; its connection stays in the pool
	if _, err := agent.Agents(ctx); err != nil {
		t.Fatal(err)
	}
	first := b.last_presented()

	b.mu.Lock()
	b.update_due = true
	b.mu.Unlock()

	renewed, err := agent.Update(ctx)
	if err != nil || renewed == nil {
		t.Fatalf("update when due: %v, %v", renewed, err)
	}
	want, _ := renewed.Serial_number()

	// the next call must present the new ID, not reuse the pooled connection
	if _, err := agent.Agents(ctx); err != nil {
		t.Fatal(err)
	}
	if got := b.last_presented(); got != want.Int64() || got == first {
		t.Fatalf("presented serial %d after rotation, want %d (first was %d)", got, want.Int64(), first)
	}

	// and the wallet holds it
	stored, _ := wallet.Load()
	stored_serial, _ := stored.Serial_number()
	if stored_serial.Cmp(want) != 0 {
		t.Fatal("the wallet must hold the new ID")
	}
}

func Test_errors_and_no_redirects(t *testing.T) {
	b := new_test_broker(t)
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := b.provision(wallet, "good-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 302 comes back as a status; the redirect is never followed
	_, err = agent.Lock(ctx, "worker-2")
	var se *Selfauthority_Error
	if !errors.As(err, &se) || se.Status() != http.StatusFound {
		t.Fatalf("want a 302 Selfauthority_Error, got %v", err)
	}
	if b.redirected {
		t.Fatal("the redirect must not be followed")
	}

	// 403 carries the server's explanation in Body, not in the message
	_, err = agent.Revoke(ctx, "worker-2")
	if !errors.As(err, &se) || se.Status() != http.StatusForbidden || se.Body() == "" {
		t.Fatalf("want a 403 with a body, got %v", err)
	}
	if Is_outage(err) {
		t.Fatal("a 403 is an answer, not an outage")
	}
}

func Test_outage(t *testing.T) {
	b := new_test_broker(t)
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := b.provision(wallet, "good-token")
	if err != nil {
		t.Fatal(err)
	}

	b.server.Close()
	_, err = agent.Update(context.Background())
	if !Is_outage(err) {
		t.Fatalf("no response must be an outage, got %v", err)
	}

	// a cancelled context is the caller's decision, not an outage
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = agent.Update(ctx)
	if err == nil || Is_outage(err) {
		t.Fatalf("cancelled: want a non-outage error, got %v", err)
	}
}

func Test_assist_requires_a_domain(t *testing.T) {
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := New_selfauthority(wallet, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if agent.Broker() != Default_broker {
		t.Fatal("default broker")
	}
	for _, d := range []string{"", "this"} {
		if _, err := agent.Assist_enroll(context.Background(), d); err == nil {
			t.Errorf("assist with %q must fail", d)
		}
	}
}

func Test_bad_trust_store_fails_early(t *testing.T) {
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	if _, err := New_selfauthority(wallet, "", []string{"/does/not/exist.pem"}); err == nil {
		t.Fatal("a missing trust store file must fail at construction")
	}
}

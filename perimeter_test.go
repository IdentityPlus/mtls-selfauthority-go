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
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func Test_service_identity(t *testing.T) {
	b := new_test_broker(t)
	b.add_service("api.example.com", false)
	_, perimeter, wallet, log := service_perimeter(t, b)
	ctx := context.Background()

	id, err := perimeter.Update_service_identity(ctx) // not due
	if err != nil || id != nil || log.count(SERVICE_NOOP) != 1 {
		t.Fatalf("update when not due: %v, %v", id, err)
	}
	if wallet.Name() != "" {
		t.Fatal("nothing may be saved when nothing was issued")
	}

	id, err = perimeter.Renew_service_identity(ctx)
	if err != nil || id == nil || log.count(SERVICE) != 1 {
		t.Fatalf("renew: %v, %v", id, err)
	}
	if wallet.Name() != "api.example.com" {
		t.Fatalf("the wallet must take the issued name, got %q", wallet.Name())
	}
	if _, err := os.Stat(filepath.Join(wallet.Folder(), "api.example.com.key")); err != nil {
		t.Fatal(err)
	}

	// "nothing to revoke" comes back as a 302 with the server's explanation
	_, err = perimeter.Revoke_service_identity(ctx, "")
	var se *Selfauthority_Error
	if !errors.As(err, &se) || se.Status() != http.StatusFound || se.Body() == "" {
		t.Fatalf("revoke: %v", err)
	}
}

func Test_trust_chain_download(t *testing.T) {
	b := new_test_broker(t)
	b.add_service("api.example.com", false)
	_, perimeter, wallet, _ := service_perimeter(t, b)

	chain, err := perimeter.Get_trust_chain(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := wallet.Load_trust_chain()
	if stored != chain {
		t.Fatal("the trust chain must be saved")
	}
	block, _ := pem.Decode([]byte(stored))
	if c, err := x509.ParseCertificate(block.Bytes); err != nil || c.Subject.CommonName != "Test Identity Plus CA" {
		t.Fatal("the saved chain must hold the CA")
	}
}

func Test_invalid_trust_chain_is_not_saved(t *testing.T) {
	b := new_test_broker(t)
	b.add_service("api.example.com", true)
	_, perimeter, wallet, _ := service_perimeter(t, b)

	if _, err := perimeter.Get_trust_chain(context.Background()); err == nil {
		t.Fatal("an invalid trust chain must be refused")
	}
	if stored, _ := wallet.Load_trust_chain(); stored != "" {
		t.Fatal("an invalid trust chain must not be saved")
	}
}

func Test_service_autorotation(t *testing.T) {
	b := new_test_broker(t)
	b.add_service("api.example.com", false)
	agent, perimeter, _, log := service_perimeter(t, b)

	if err := perimeter.Enable_autorotation(10 * time.Millisecond); err == nil {
		t.Fatal("service rotation requires the agent's")
	}

	agent.Enable_autorotation(time.Hour)
	if err := perimeter.Enable_autorotation(10 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service checks", func() bool { return log.count(SERVICE_NOOP) >= 2 })

	b.set_due(true)
	eventually(t, "a service rotation", func() bool { return log.count(SERVICE) >= 1 })
	b.set_due(false)

	agent.Disable_autorotation() // cascades
	eventually(t, "the service rotation to stop", func() bool { return !perimeter.Is_autorotating() })
}

func Test_managed_service_identity(t *testing.T) {
	b := new_test_broker(t)
	b.add_managed("a.x.mtls.app")
	b.add_service("unused.example.com", false) // for the trust chain
	agent, log := enrolled(t, b)
	ctx := context.Background()
	dir := t.TempDir()

	wallet, err := Managed_service_wallet(dir, "a.x.mtls.app")
	if err != nil {
		t.Fatal(err)
	}
	if wallet.Folder() != filepath.Join(dir, "a.x.mtls.app", "service-id") {
		t.Fatalf("a managed service ID goes to the service-id of the service's identity directory: %s", wallet.Folder())
	}

	id, err := agent.Managed_service_identity(ctx, "a.x.mtls.app", "issue", wallet)
	if err != nil || id == nil || id.Name != "a.x.mtls.app" || log.count(SERVICE) != 1 {
		t.Fatalf("issue: %v, %v", id, err)
	}
	if stored, _ := wallet.Load(); stored == nil || wallet.Name() != "a.x.mtls.app" {
		t.Fatal("the managed service ID must be saved in its own wallet")
	}

	// the trust chain nginx needs, in the same folder
	if _, err := agent.Save_trust_chain(ctx, wallet); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.x.mtls.app", "service-id", Trust_chain_file)); err != nil {
		t.Fatal("the trust chain must be saved next to the managed service ID:", err)
	}

	// the service's own agent, enrolled later in <dir>/a.x.mtls.app, finds the same service ID
	own, _ := Service_wallet(filepath.Join(dir, "a.x.mtls.app"))
	if stored, _ := own.Load(); stored == nil || own.Name() != "a.x.mtls.app" {
		t.Fatal("the service's own wallet must find the managed service ID")
	}

	if id, err := agent.Managed_service_identity(ctx, "a.x.mtls.app", "update", wallet); err != nil || id != nil {
		t.Fatalf("update when not due: %v, %v", id, err)
	}

	// a service the agent does not manage: 403 with the server's explanation
	other, _ := Managed_service_wallet(dir, "b.x.mtls.app")
	_, err = agent.Managed_service_identity(ctx, "b.x.mtls.app", "issue", other)
	var se *Selfauthority_Error
	if !errors.As(err, &se) || se.Status() != http.StatusForbidden {
		t.Fatalf("unmanaged service: %v", err)
	}

	// validation before any call
	for _, c := range []struct{ domain, verb string }{{"", "issue"}, {"this", "issue"}, {"a.x.mtls.app", "revoke"}} {
		if _, err := agent.Managed_service_identity(ctx, c.domain, c.verb, wallet); err == nil {
			t.Errorf("%q %q must be refused", c.domain, c.verb)
		}
	}
	if _, err := Managed_service_wallet(dir, "../escape"); err == nil {
		t.Error("a domain with a path separator must be refused as a folder")
	}
}

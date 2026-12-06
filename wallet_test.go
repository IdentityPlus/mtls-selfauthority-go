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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func Test_agent_wallet_round_trip(t *testing.T) {
	dir := t.TempDir()
	w, err := Agent_wallet(dir, "worker-1")
	if err != nil {
		t.Fatal(err)
	}

	if id, err := w.Load(); err != nil || id != nil {
		t.Fatalf("empty wallet: want nil, nil; got %v, %v", id, err)
	}

	saved := test_id(t, "worker-1", 42)
	if err := w.Save(saved); err != nil {
		t.Fatal(err)
	}

	loaded, err := w.Load()
	if err != nil || loaded == nil {
		t.Fatalf("load after save: %v, %v", loaded, err)
	}
	if loaded.Password != saved.Password || string(loaded.P12) != string(saved.P12) {
		t.Fatalf("loaded ID differs from saved one: %v", loaded)
	}

	serial, err := loaded.Serial_number()
	if err != nil || serial.Int64() != 42 {
		t.Fatalf("serial: %v, %v", serial, err)
	}
}

func Test_wallet_permissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := t.TempDir()
	w, _ := Agent_wallet(dir, "worker-1")
	if err := w.Save(test_id(t, "worker-1", 1)); err != nil {
		t.Fatal(err)
	}

	want := map[string]os.FileMode{".p12": 0o600, ".password": 0o600, ".key": 0o600, ".cer": 0o644}
	for ext, mode := range want {
		info, err := os.Stat(filepath.Join(dir, "worker-1"+ext))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != mode {
			t.Errorf("%s: want %o, got %o", ext, mode, info.Mode().Perm())
		}
	}

	// no temporary files left behind
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temporary file: %s", e.Name())
		}
	}
}

func Test_wallet_refuses_not_issued(t *testing.T) {
	dir := t.TempDir()
	w, _ := Agent_wallet(dir, "worker-1")
	good := test_id(t, "worker-1", 7)
	if err := w.Save(good); err != nil {
		t.Fatal(err)
	}

	// a "nothing to do" response must never replace a working ID
	no_op := &MTLS_ID{Error: "no change: worker-1 expires in 80 days (88%)"}
	if err := w.Save(no_op); err == nil {
		t.Fatal("saving a not-issued ID must fail")
	}

	loaded, _ := w.Load()
	if loaded == nil || loaded.Password != good.Password {
		t.Fatal("the previous ID must stay intact")
	}
}

func Test_wallet_rejects_unsafe_names(t *testing.T) {
	for _, name := range []string{"", " ", ".", "..", "../etc/x", `a\b`, ".hidden"} {
		if _, err := Agent_wallet(t.TempDir(), name); err == nil {
			t.Errorf("name %q must be rejected", name)
		}
	}

	// a service name arriving from the server is checked too
	w, _ := Service_wallet(t.TempDir())
	id := test_id(t, "../escape", 1)
	if err := w.Save(id); err == nil {
		t.Error("service name with a path separator must be rejected")
	}
}

func Test_service_wallet_learns_name(t *testing.T) {
	dir := t.TempDir()
	w, _ := Service_wallet(dir)
	if w.Name() != "" {
		t.Fatal("name must be empty before any ID")
	}
	if id, err := w.Load(); err != nil || id != nil {
		t.Fatalf("empty service wallet: %v, %v", id, err)
	}

	if err := w.Save(test_id(t, "old.example.com", 1)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // distinct modification times
	if err := w.Save(test_id(t, "new.example.com", 2)); err != nil {
		t.Fatal(err)
	}

	// a fresh wallet on the same folder finds the newest bundle and takes its name
	fresh, _ := Service_wallet(dir)
	loaded, err := fresh.Load()
	if err != nil || loaded == nil {
		t.Fatal(err)
	}
	if fresh.Name() != "new.example.com" || loaded.Name != "new.example.com" {
		t.Fatalf("want new.example.com, got %q", fresh.Name())
	}

	if _, err := os.Stat(filepath.Join(dir, "service-id", "new.example.com.key")); err != nil {
		t.Fatal("service ID must be in the service-id folder:", err)
	}
}

func Test_trust_chain(t *testing.T) {
	w, _ := Service_wallet(t.TempDir())

	if pem, err := w.Load_trust_chain(); err != nil || pem != "" {
		t.Fatalf("no trust chain yet: %q, %v", pem, err)
	}

	chain := string(test_id(t, "ca", 1).Certificate)
	if err := w.Save_trust_chain(chain); err != nil {
		t.Fatal(err)
	}
	loaded, err := w.Load_trust_chain()
	if err != nil || loaded != chain {
		t.Fatalf("trust chain round trip: %v", err)
	}
	if filepath.Base(w.Trust_chain_path()) != "identity-plus-root-ca.cer" {
		t.Fatal("trust chain file name must match the CLI's")
	}
}

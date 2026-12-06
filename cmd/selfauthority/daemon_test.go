/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
)

func Test_rotation_command(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	out := filepath.Join(t.TempDir(), "hook.txt")
	app := &cli{config: &config{Id_directory: "/ids"}}

	app.run_hook(context.Background(), `echo "$SELFAUTHORITY_EVENT $SELFAUTHORITY_NAME $SELFAUTHORITY_ID_DIRECTORY" > `+out, selfauthority.SERVICE, &selfauthority.MTLS_ID{Name: "api.example.com"})

	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "SERVICE api.example.com /ids" {
		t.Fatalf("hook environment: %q", got)
	}

	// a failing command is logged, not fatal; an empty one does nothing
	app.run_hook(context.Background(), "exit 3", selfauthority.AGENT, &selfauthority.MTLS_ID{})
	app.run_hook(context.Background(), "  ", selfauthority.AGENT, &selfauthority.MTLS_ID{})
}

/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Command journey runs the library against a live Identity Plus broker, step by step, like
// libj's Identity_Journey: enrollment (with a token, or interactively), agent calls and ID
// rotation, then automatic rotation every minute until Enter is pressed.
//
//	go run ./internal/journey -dir /path/to/ids -broker mtlsid.org [-token ...] [-email ...]
//
// Flags:
//
//	-dir     directory for the IDs, in the CLI layout; keep it between runs (required)
//	-broker  identity broker; identity.plus by default
//	-name    agent name; "go agent" by default
//	-token   autoprovisioning token, for the first run; without it, and with an empty wallet,
//	         the journey enrolls interactively (QR code, or email with -email)
//	-email   email address for the interactive enrollment; without it, scan the QR code
//	-assist  a service domain to create an enrollment token for (this agent's service, or one
//	         it administers)
//	-trust   extra PEM files to trust for the broker's servers, comma separated;
//	         <dir>/service-id/identity-plus-root-ca.cer is added if it exists
//	-validate  a client certificate serial number (decimal, or 0x hex): runs the service side, as
//	           libj's journey does: trust chain, service ID update and renewal, validation and
//	           caching, binding and unbinding a fake local account, serialization, an intent.
//	           Needs a service agent: Identity Plus only answers these calls from agents of a service.
//	           Renews the service ID in <dir>/service-id.
//	-dark    draw the QR code for a dark terminal background
//	-debug   log every call to Identity Plus (method and URL only)
//
// A failing step is reported and does not stop the run.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
	"github.com/IdentityPlus/mtls-selfauthority-go/v3/internal/interactive"
)

var stdin = bufio.NewReader(os.Stdin)

func main() {
	dir := flag.String("dir", "", "directory for the IDs (required)")
	broker := flag.String("broker", selfauthority.Default_broker, "identity broker")
	name := flag.String("name", "go agent", "agent name")
	token := flag.String("token", "", "autoprovisioning token (first run)")
	email := flag.String("email", "", "email address for the interactive enrollment")
	assist := flag.String("assist", "", "service domain to create an enrollment token for")
	trust := flag.String("trust", "", "extra PEM files to trust, comma separated")
	validate := flag.String("validate", "", "client certificate serial number to validate (decimal or 0x hex)")
	dark := flag.Bool("dark", false, "draw the QR code for a dark terminal")
	debug := flag.Bool("debug", false, "log every call to Identity Plus")
	flag.Parse()

	if *dir == "" {
		flag.Usage()
		os.Exit(2)
	}
	if *debug {
		slog.SetLogLoggerLevel(slog.LevelDebug)
	}

	var trust_store []string
	for _, f := range strings.Split(*trust, ",") {
		if f = strings.TrimSpace(f); f != "" {
			trust_store = append(trust_store, f)
		}
	}
	if root := filepath.Join(*dir, "service-id", selfauthority.Trust_chain_file); exists(root) {
		trust_store = append(trust_store, root)
	}

	wallet, err := selfauthority.Agent_wallet(*dir, *name)
	check(err)
	agent, err := selfauthority.New_selfauthority(wallet, *broker, trust_store)
	check(err)

	ctx := context.Background()
	fmt.Printf("broker: %s, agent: %q, wallet: %s, has ID: %v\n", agent.Broker(), wallet.Name(), wallet.Folder(), agent.Has_id())

	if !agent.Has_id() {
		enrollment_token := strings.TrimSpace(*token)
		if enrollment_token == "" {
			fmt.Println("\nNo ID in the wallet and no token: enrolling interactively")
			enrollment_token, err = interactive.Token(ctx, agent, *email, &interactive.Terminal{In: stdin, Out: os.Stdout, Dark: *dark})
			check(err)
		}
		step("Enrolling", func() (any, error) { return agent.Enroll(ctx, enrollment_token) })
	}

	step("Checking connection type", func() (any, error) { return agent.Connection_type(ctx) })
	step("Getting agents", func() (any, error) { return agent.Agents(ctx) })
	step("Updating agent ID (nil if not due)", func() (any, error) { return agent.Update(ctx) })
	step("Renewing agent ID", func() (any, error) { return agent.Renew(ctx) })
	step("Checking connection type with the renewed ID", func() (any, error) { return agent.Connection_type(ctx) })
	step("Getting agents with the renewed ID", func() (any, error) { return agent.Agents(ctx) })
	if *assist != "" {
		step("Assisting an enrollment for "+*assist, func() (any, error) { return agent.Assist_enroll(ctx, *assist) })
	}

	if *validate != "" {
		perimeter_journey(ctx, agent, *dir, *validate)
	}

	fmt.Println("\nEnabling autorotation every minute, with a rotation listener... press Enter to exit")
	agent.On_rotation(func(event selfauthority.Rotation_Event, id *selfauthority.MTLS_ID) {
		fmt.Printf("... %s %v\n", event, id)
		fmt.Println("press Enter to exit")
	})
	check(agent.Enable_autorotation(time.Minute))

	stdin.ReadString('\n')
	agent.Close()
}

// fake_account is the local account bound and unbound in the journey, as in libj's.
const fake_account = "xyz-fake-self-account-for-testing"

// perimeter_journey runs the service side, as libj's journey does: the service ID and trust
// chain, validation and caching, binding a fake local account, serialization, and an intent.
// Needs a service agent: Identity Plus only answers these calls from agents of a service.
func perimeter_journey(ctx context.Context, agent *selfauthority.Selfauthority, dir string, target string) {
	serial, ok := new(big.Int).SetString(strings.TrimSpace(target), 0) // base 0: decimal, or 0x for hex
	if !ok {
		check(fmt.Errorf("not a serial number: %s", target))
	}

	service_wallet, err := selfauthority.Service_wallet(dir)
	check(err)
	perimeter, err := selfauthority.New_perimeter(agent, service_wallet, nil, selfauthority.Cache_Windows{})
	check(err)

	invalid, _ := new(big.Int).SetString("129411812341234123412341234123412341234", 10)

	step("Getting the trust chain", func() (any, error) { return perimeter.Get_trust_chain(ctx) })
	step("Updating the service ID (nil if not due)", func() (any, error) { return perimeter.Update_service_identity(ctx) })
	step("Renewing the service ID", func() (any, error) { return perimeter.Renew_service_identity(ctx) })

	step("Validating the certificate "+serial.String(), func() (any, error) { return perimeter.Identity_profile(ctx, serial) })
	step("Validating an invalid certificate", func() (any, error) { return perimeter.Identity_profile(ctx, invalid) })
	step("Validating the same certificate again (from the cache)", func() (any, error) { return perimeter.Identity_profile(ctx, serial) })

	step("Binding a fake local account ("+fake_account+")", func() (any, error) { return perimeter.Bind(ctx, fake_account, serial) })
	step("Validating again: the bound profile replaced the cached one", func() (any, error) { return perimeter.Identity_profile(ctx, serial) })

	step("Checking that a cached profile survives serialization (10000 round trips)", func() (any, error) {
		profile, err := perimeter.Identity_profile(ctx, serial)
		if err != nil {
			return nil, err
		}
		original := selfauthority.Backup_Identity_Profile{Profile: profile, Received_at: 99}
		before, err := json.Marshal(original)
		if err != nil {
			return nil, err
		}
		current := original
		for i := 0; i < 10000; i++ {
			encoded, err := json.Marshal(current)
			if err != nil {
				return nil, err
			}
			var echo selfauthority.Backup_Identity_Profile
			if err := json.Unmarshal(encoded, &echo); err != nil {
				return nil, err
			}
			current = echo
		}
		// compared as stored: an empty list and a missing one are the same profile
		after, err := json.Marshal(current)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(before, after) {
			return nil, fmt.Errorf("the profile changed: %v became %v", original.Profile, current.Profile)
		}
		return "checked", nil
	})

	step("Validating the same certificate again (from the cache)", func() (any, error) { return perimeter.Identity_profile(ctx, serial) })
	step("Unbinding the fake local account", func() (any, error) { return perimeter.Unbind(ctx, fake_account) })
	step("Validating again: the unbind invalidated the cache", func() (any, error) { return perimeter.Identity_profile(ctx, serial) })

	step("Creating an intent (discover)", func() (any, error) {
		return perimeter.Create_intent(ctx, "journey-session", selfauthority.Intent_discover, false)
	})
}

var counter = 0

// step runs one step, printing its number, result (or error) and duration.
func step(subject string, run func() (any, error)) {
	start := time.Now()
	fmt.Printf("\n%02d. %s:\n", counter, subject)
	counter++

	result, err := run()
	if err != nil {
		fmt.Println("failed:", err)
		var se *selfauthority.Selfauthority_Error
		if errors.As(err, &se) && se.Body() != "" {
			fmt.Println("server said:", se.Body())
		}
	} else {
		fmt.Println(result)
	}
	fmt.Printf("----------------\ndt = %v\n", time.Since(start).Round(time.Millisecond))
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

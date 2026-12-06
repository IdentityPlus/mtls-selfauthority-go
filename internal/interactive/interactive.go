/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Package interactive drives the interactive session from a terminal: it shows the QR code,
// asks for the emailed code, the name and the terms of service, and returns the enrollment
// token. Shared by the selfauthority CLI and the journey.
package interactive

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
)

// Wait_timeout is how long to wait for the person to authorize from another device.
const Wait_timeout = 5 * time.Minute

// Terminal is where prompts go and answers come from.
type Terminal struct {
	In   *bufio.Reader
	Out  io.Writer
	Dark bool // draw the QR code for a dark background
}

// Token starts a session, shows the QR code and runs it to an enrollment token. With an email
// address, Identity Plus sends a verification code there; without one, the person scans the QR
// code with a device that has an ID.
func Token(ctx context.Context, agent *selfauthority.Selfauthority, email string, term *Terminal) (string, error) {
	session, err := agent.Create_session(ctx)
	if err != nil {
		return "", err
	}

	fmt.Fprintln(term.Out)
	fmt.Fprint(term.Out, session.Qr_terminal(term.Dark))
	fmt.Fprintln(term.Out, session.Authorization_url)
	fmt.Fprintln(term.Out, "\nScan the QR code with the Identity Plus app or a phone that has an ID, or open the URL in a browser that has one.")

	fmt.Fprintln(term.Out, "solving the proof of work ...")
	if session, err = agent.Authorize_session(ctx, session, email); err != nil {
		return "", err
	}

	return Continue(ctx, agent, session, email, term)
}

// Continue runs a session from its current state to an enrollment token: verifies the email
// address, signs up if there is no account yet, or waits for the person to authorize.
func Continue(ctx context.Context, agent *selfauthority.Selfauthority, session *selfauthority.Insecure_Session, email string, term *Terminal) (string, error) {
	var err error

	if session.Status == selfauthority.Status_awaiting_proof_of_email {
		to := "your email address"
		if email != "" {
			to = email
		}
		code := Ask(term, fmt.Sprintf("Verification code sent to %s (it starts with %s): ", to, session.Code_hint))
		if session, err = agent.Verify_email(ctx, session.Id, code); err != nil {
			return "", err
		}
	}

	if session.Status == selfauthority.Status_new_selfauthority {
		fmt.Fprintln(term.Out, "There is no Identity Plus account for this address yet: signing up.")
		name := Ask(term, "Your name: ")
		accepted := strings.EqualFold(Ask(term, "Do you accept the Identity Plus terms of service? [y/N] "), "y")
		if session, err = agent.Sign_up(ctx, session.Id, name, accepted); err != nil {
			return "", err
		}
	}

	if session.Status != selfauthority.Status_authenticated {
		fmt.Fprintf(term.Out, "waiting for authorization (%v) ...\n", Wait_timeout)
		wait, cancel := context.WithTimeout(ctx, Wait_timeout)
		defer cancel()
		if session, err = agent.Wait_for_authorization(wait, session.Id); err != nil {
			return "", err
		}
	}

	fmt.Fprintln(term.Out, "authorized")
	return agent.Session_token(ctx, session.Id)
}

// Ask prints a prompt and returns the answer, trimmed.
func Ask(term *Terminal, prompt string) string {
	fmt.Fprint(term.Out, prompt)
	line, _ := term.In.ReadString('\n')
	return strings.TrimSpace(line)
}

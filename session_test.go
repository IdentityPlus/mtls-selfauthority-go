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
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func Test_solve_challenge(t *testing.T) {
	for _, solution := range []string{"7", "0042", "999999", "000000"} {
		sum := sha256.Sum256([]byte(solution + "salt"))
		answer, err := Solve_challenge(context.Background(), &Simple_Challenge{Challenge: hex.EncodeToString(sum[:]), Length: 6, Salt: "salt"})
		if err != nil || answer != solution {
			t.Errorf("solution %q: got %q, %v", solution, answer, err)
		}
	}

	if _, err := Solve_challenge(context.Background(), &Simple_Challenge{Challenge: "00", Length: 3, Salt: "x"}); err == nil {
		t.Error("an unsolvable challenge must fail")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Solve_challenge(ctx, &Simple_Challenge{Challenge: "00", Length: 6}); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled context must stop the search, got %v", err)
	}
}

func Test_session_with_email_and_sign_up(t *testing.T) {
	b := new_test_broker(t)
	f := &fake_sessions{solution: "008151"}
	b.add_sessions(f)
	agent := new_agent(t, b)
	ctx := context.Background()

	session, err := agent.Create_session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if session.Challenge == nil || session.Authorization_url == "" {
		t.Fatalf("session: %+v", session)
	}

	session, err = agent.Authorize_session(ctx, session, "someone@example.com")
	if err != nil || session.Status != Status_awaiting_proof_of_email || session.Code_hint != "12" {
		t.Fatalf("authorize with email: %+v, %v", session, err)
	}

	// a wrong code is a 403 with the server's explanation
	_, err = agent.Verify_email(ctx, session.Id, "00000000")
	var se *Selfauthority_Error
	if !errors.As(err, &se) || se.Status() != http.StatusForbidden || !strings.Contains(se.Body(), "verification failed") {
		t.Fatalf("wrong code: %v", err)
	}

	session, err = agent.Verify_email(ctx, session.Id, " 12345678 ")
	if err != nil || session.Status != Status_new_selfauthority {
		t.Fatalf("verify: %+v, %v", session, err)
	}

	if _, err := agent.Sign_up(ctx, session.Id, "Stefan", false); err == nil {
		t.Fatal("sign up without accepting the terms must fail")
	}
	session, err = agent.Sign_up(ctx, session.Id, "Stefan", true)
	if err != nil || session.Status != Status_authenticated {
		t.Fatalf("sign up: %+v, %v", session, err)
	}

	// the token enrolls the agent
	token, err := agent.Session_token(ctx, session.Id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(ctx, token); err != nil || !agent.Has_id() {
		t.Fatalf("enroll with the session token: %v", err)
	}
}

func Test_session_with_existing_account(t *testing.T) {
	b := new_test_broker(t)
	f := &fake_sessions{solution: "31", known_emails: map[string]bool{"known@example.com": true}}
	b.add_sessions(f)
	agent := new_agent(t, b)
	ctx := context.Background()

	session, _ := agent.Create_session(ctx)
	session, err := agent.Authorize_session(ctx, session, "known@example.com")
	if err != nil {
		t.Fatal(err)
	}
	session, err = agent.Verify_email(ctx, session.Id, "12345678")
	if err != nil || session.Status != Status_authenticated {
		t.Fatalf("a known address must authenticate directly: %+v, %v", session, err)
	}
}

func Test_session_with_qr_scan(t *testing.T) {
	b := new_test_broker(t)
	f := &fake_sessions{solution: "500000", authorize_on: 3} // the person "scans" during the third wait
	b.add_sessions(f)
	agent := new_agent(t, b)
	ctx := context.Background()

	session, _ := agent.Create_session(ctx)
	session, err := agent.Authorize_session(ctx, session, "")
	if err != nil || session.Status != Status_proof_of_work {
		t.Fatalf("authorize without email: %+v, %v", session, err)
	}

	// not yet authorized: get-token fails
	if _, err := agent.Session_token(ctx, session.Id); err == nil {
		t.Fatal("no token before authorization")
	}

	session, err = agent.Wait_for_authorization(ctx, session.Id)
	if err != nil || session.Status != Status_authenticated || f.waits != 3 {
		t.Fatalf("wait: %+v, %v after %d waits", session, err, f.waits)
	}

	if token, err := agent.Session_token(ctx, session.Id); err != nil || token != "good-token" {
		t.Fatalf("token: %q, %v", token, err)
	}
}

func Test_wait_stops_with_the_context(t *testing.T) {
	b := new_test_broker(t)
	b.add_sessions(&fake_sessions{solution: "1"}) // never authorized
	agent := new_agent(t, b)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := agent.Wait_for_authorization(ctx, "sess-1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the deadline, got %v", err)
	}
}

func Test_qr_terminal(t *testing.T) {
	session := &Insecure_Session{Authorization_qr_code: fake_qr}

	matrix := session.Qr_matrix()
	if len(matrix) != 5 || len(matrix[0]) != 7 || !matrix[0][0] || matrix[0][3] {
		t.Fatalf("matrix: %v", matrix)
	}

	normal := strings.Split(strings.TrimRight(session.Qr_terminal(false), "\n"), "\n")
	inverted := strings.Split(strings.TrimRight(session.Qr_terminal(true), "\n"), "\n")

	// (5 rows + 2*2 quiet) = 9 module rows -> 5 lines; 7 + 2*2 = 11 columns
	if len(normal) != 5 || len([]rune(normal[0])) != 11 {
		t.Fatalf("size: %d lines of %d", len(normal), len([]rune(normal[0])))
	}
	// the quiet zone is blank normally, and solid when inverted
	if strings.TrimSpace(normal[0]) != "" || strings.Trim(inverted[0], "█") != "" {
		t.Fatalf("quiet zone:\n%q\n%q", normal[0], inverted[0])
	}
	t.Logf("\n%s", session.Qr_terminal(false))
}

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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The interactive session: how a person authorizes an enrollment from a command line, without
// an autoprovisioning token prepared in advance. It runs over TLS without a client certificate.
//
//	session, _ := agent.Create_session(ctx)
//	fmt.Println(session.Qr_terminal(false), session.Authorization_url)
//	session, _ = agent.Authorize_session(ctx, session, email)   // solves the proof of work
//
//	with an email address:          session.Status is Status_awaiting_proof_of_email
//	    session, _ = agent.Verify_email(ctx, session.Id, code_from_the_email)
//	    if session.Status == Status_new_selfauthority {   // no Identity Plus account for this address yet
//	        session, _ = agent.Sign_up(ctx, session.Id, name, true)
//	    }
//	without one:                     the person scans the QR code with a device that has an ID
//	    session, _ = agent.Wait_for_authorization(ctx, session.Id)
//
//	token, _ := agent.Session_token(ctx, session.Id)     // once Status_authenticated
//	agent.Enroll(ctx, token)
//
// The token enrolls the agent into the person's own (personal) selfauthority.

// Session_Status is the state of an interactive session, as Identity Plus reports it.
type Session_Status string

const (
	Status_unknown                 Session_Status = "unknown"                 // just created
	Status_proof_of_work           Session_Status = "proof_of_work"           // challenge solved, waiting for the person
	Status_awaiting_proof_of_email Session_Status = "awaiting_proof_of_email" // verification code sent by email
	Status_proof_of_email          Session_Status = "proof_of_email"
	Status_proof_of_key            Session_Status = "proof_of_key"
	Status_authenticated           Session_Status = "authenticated"     // authorized: the token can be requested
	Status_new_selfauthority       Session_Status = "new_selfauthority" // email verified, no account yet: sign up
)

// Simple_Challenge is the proof of work Identity Plus asks for before acting on a session: a
// number of up to Length digits that, followed by Salt, has the SHA-256 hash Challenge.
type Simple_Challenge struct {
	Challenge string `json:"challenge"`
	Length    int    `json:"length"`
	Salt      string `json:"salt"`
}

// Insecure_Session is an interactive session, as Identity Plus returns it at each step.
// "Insecure" because it runs without a client certificate.
type Insecure_Session struct {
	Id                    string            `json:"id"`
	Status                Session_Status    `json:"status"`
	Authorization_url     string            `json:"authorization_url"`     // for a browser with an ID
	Authorization_qr_code string            `json:"authorization_qr_code"` // the same URL as a QR matrix
	Challenge             *Simple_Challenge `json:"challenge"`             // proof of work, if one is due
	Code_hint             string            `json:"code_hint"`             // first characters of the emailed code
	Intent_type           string            `json:"intent_type"`
}

// ------------------------------------------------------------------ the steps

// Create_session starts an interactive session: the authorization URL and QR code to show
// the person, and the proof of work to solve before going on.
func (s *Selfauthority) Create_session(ctx context.Context) (*Insecure_Session, error) {
	return s.session_call(ctx, http.MethodPost, "/session/create", nil, "Unable to create a session")
}

// Resume_session returns the current state of a session, with a new proof of work if the
// previous one was not solved.
func (s *Selfauthority) Resume_session(ctx context.Context, session_id string) (*Insecure_Session, error) {
	return s.session_call(ctx, http.MethodGet, "/session/"+segment(session_id)+"/resume", nil, "Unable to resume the session")
}

// Authorize_session solves the session's proof of work and submits it. With an email
// address, Identity Plus sends a verification code there (Status_awaiting_proof_of_email; the
// first characters are in Code_hint): continue with Verify_email. Without one
// (Status_proof_of_work), the person authorizes by opening the authorization URL with a
// device that has an ID: continue with Wait_for_authorization.
func (s *Selfauthority) Authorize_session(ctx context.Context, session *Insecure_Session, email_address string) (*Insecure_Session, error) {
	if session == nil || session.Id == "" {
		return nil, errors.New("no session to authorize")
	}

	answer := ""
	if session.Challenge != nil && session.Challenge.Challenge != "" {
		var err error
		if answer, err = Solve_challenge(ctx, session.Challenge); err != nil {
			return nil, err
		}
	}

	body, err := json.Marshal(challenge_answer{Result: answer, Email_address: strings.TrimSpace(email_address)})
	if err != nil {
		return nil, err
	}
	return s.session_call(ctx, http.MethodPost, "/session/"+segment(session.Id)+"/authorize-with-email", body, "Unable to authorize the session")
}

// Verify_email submits the code Identity Plus sent by email. The result is Status_authenticated
// if the address belongs to an Identity Plus account, Status_new_selfauthority if it does not
// (continue with Sign_up).
func (s *Selfauthority) Verify_email(ctx context.Context, session_id string, code string) (*Insecure_Session, error) {
	body, err := json.Marshal(challenge_answer{Result: strings.TrimSpace(code)})
	if err != nil {
		return nil, err
	}
	return s.session_call(ctx, http.MethodPost, "/session/"+segment(session_id)+"/verify-email", body, "Email verification failed")
}

// Sign_up creates an Identity Plus account (a personal selfauthority) for the verified email
// address, under the given name. The person must have accepted the terms of service.
func (s *Selfauthority) Sign_up(ctx context.Context, session_id string, name string, tos_accepted bool) (*Insecure_Session, error) {
	if !tos_accepted {
		return nil, errors.New("the terms of service must be accepted to sign up")
	}
	body, err := json.Marshal(map[string]any{"name": strings.TrimSpace(name), "tos_accepted": true})
	if err != nil {
		return nil, err
	}
	return s.session_call(ctx, http.MethodPost, "/session/"+segment(session_id)+"/sign-up", body, "Sign up failed")
}

// Wait_for_authorization waits until the person authorizes the session (Status_authenticated),
// polling Identity Plus (each call waits up to 10 seconds on the server). It waits until ctx is
// done: give it a deadline. Calls that get no response are retried.
func (s *Selfauthority) Wait_for_authorization(ctx context.Context, session_id string) (*Insecure_Session, error) {
	target := s.Endpoint() + "/session/" + segment(session_id) + "/wait-for-authorization?timeout=10"

	for {
		response, err := send(ctx, s.insecure_http, http.MethodGet, target, nil, nil)
		if err != nil {
			if !Is_outage(err) {
				return nil, err // includes ctx done
			}
			slog.Debug("waiting for authorization: no response, retrying", "error", err)
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("stopped waiting for authorization: %w", ctx.Err())
			case <-time.After(2 * time.Second):
			}
			continue
		}

		if response.Status == http.StatusFound { // the server's keep-alive ran out: not authorized yet
			if ctx.Err() != nil {
				return nil, fmt.Errorf("stopped waiting for authorization: %w", ctx.Err())
			}
			continue
		}

		return decode_session(response, "Waiting for authorization failed")
	}
}

// Session_token returns the autoprovisioning token of an authenticated session: single use,
// for Enroll.
func (s *Selfauthority) Session_token(ctx context.Context, session_id string) (string, error) {
	response, err := send(ctx, s.insecure_http, http.MethodGet, s.Endpoint()+"/session/"+segment(session_id)+"/get-token", nil, nil)
	if err != nil {
		return "", err
	}
	if !response.Is_success() {
		return "", new_error("Unable to get the enrollment token", response.Status, string(response.Body), nil)
	}

	var enrollment struct {
		Autoprovisioning_token string `json:"autoprovisioning_token"`
	}
	if err := json.Unmarshal(response.Body, &enrollment); err != nil || enrollment.Autoprovisioning_token == "" {
		return "", new_error("No autoprovisioning token in the response", response.Status, "", err) // never the body: it holds the token
	}
	return enrollment.Autoprovisioning_token, nil
}

// ------------------------------------------------------------------ proof of work

// challenge_pool is the alphabet of challenge solutions (the server's RANDOM_NUMBERS_POOL).
const challenge_pool = "0123456789"

// Solve_challenge finds the proof of work: the string of up to challenge.Length digits that,
// followed by the salt, hashes (SHA-256, hex) to challenge.Challenge. Shorter candidates are
// tried first, leading zeros included, as the CLI always has. Takes well under a second for
// the server's 6 digits; stops if ctx is done.
func Solve_challenge(ctx context.Context, challenge *Simple_Challenge) (string, error) {
	if challenge == nil || challenge.Length <= 0 || challenge.Length > 9 {
		return "", errors.New("invalid challenge")
	}
	target := strings.ToLower(challenge.Challenge)
	salt := []byte(challenge.Salt)

	candidate := make([]byte, 0, challenge.Length+len(salt))
	for length := 1; length <= challenge.Length; length++ {
		limit := 1
		for i := 0; i < length; i++ {
			limit *= len(challenge_pool)
		}

		for n := 0; n < limit; n++ {
			if n%65536 == 0 && ctx.Err() != nil {
				return "", ctx.Err()
			}

			// the number, zero padded to the length, then the salt
			candidate = candidate[:0]
			digits := strconv.Itoa(n)
			for i := len(digits); i < length; i++ {
				candidate = append(candidate, '0')
			}
			candidate = append(candidate, digits...)
			candidate = append(candidate, salt...)

			sum := sha256.Sum256(candidate)
			if hex.EncodeToString(sum[:]) == target {
				return string(candidate[:length]), nil
			}
		}
	}

	return "", errors.New("the challenge has no solution within its length")
}

// ------------------------------------------------------------------ QR code

// Qr_matrix returns the authorization QR code as rows of modules, true for dark. Identity Plus
// sends it as rows of 0 and 1, separated by ";".
func (session *Insecure_Session) Qr_matrix() [][]bool {
	var matrix [][]bool
	for _, row := range strings.Split(session.Authorization_qr_code, ";") {
		row = strings.TrimSpace(row)
		if row == "" {
			continue
		}
		modules := make([]bool, len(row))
		for i := range row {
			modules[i] = row[i] == '1'
		}
		matrix = append(matrix, modules)
	}
	return matrix
}

// Qr_terminal renders the authorization QR code for a terminal, two rows of modules per line,
// with a quiet zone around it. Dark modules are drawn as blocks, which reads correctly on a
// light background; pass invert for a dark background (phone cameras read either, but some
// scanners only read the correct one).
func (session *Insecure_Session) Qr_terminal(invert bool) string {
	matrix := session.Qr_matrix()
	if len(matrix) == 0 {
		return ""
	}

	const quiet = 2 // light modules around the code
	width := 0
	for _, row := range matrix {
		width = max(width, len(row))
	}
	width += 2 * quiet
	height := len(matrix) + 2*quiet

	dark := func(y, x int) bool {
		y, x = y-quiet, x-quiet
		value := y >= 0 && y < len(matrix) && x >= 0 && x < len(matrix[y]) && matrix[y][x]
		return value != invert
	}

	var out strings.Builder
	for y := 0; y < height; y += 2 {
		for x := 0; x < width; x++ {
			top, bottom := dark(y, x), y+1 < height && dark(y+1, x)
			switch {
			case top && bottom:
				out.WriteString("█")
			case top:
				out.WriteString("▀")
			case bottom:
				out.WriteString("▄")
			default:
				out.WriteString(" ")
			}
		}
		out.WriteString("\n")
	}
	return out.String()
}

// ------------------------------------------------------------------ internals

// challenge_answer is the body of authorize-with-email and verify-email.
type challenge_answer struct {
	Result        string `json:"result"`
	Email_address string `json:"email_address,omitempty"`
}

// session_call makes a session call without a client certificate and reads the session.
func (s *Selfauthority) session_call(ctx context.Context, method string, path string, body []byte, failure string) (*Insecure_Session, error) {
	response, err := send(ctx, s.insecure_http, method, s.Endpoint()+path, body, nil)
	if err != nil {
		return nil, err
	}
	return decode_session(response, failure)
}

// decode_session reads the session in a 2xx response; any other status is an error carrying
// the server's explanation.
func decode_session(response *HTTP_Response, failure string) (*Insecure_Session, error) {
	if !response.Is_success() {
		return nil, new_error(failure, response.Status, string(response.Body), nil)
	}

	var session Insecure_Session
	if err := json.Unmarshal(response.Body, &session); err != nil {
		return nil, new_error(failure+": unreadable response", response.Status, "", err)
	}
	return &session, nil
}

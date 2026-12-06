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
	"errors"
	"fmt"
)

// Selfauthority_Error is a failed call to Identity Plus: a transport error, where no response
// was received (status 0), an error status, an unreadable response, or an error reported
// in the response body.
//
// Status() lets callers tell these apart; Is_outage reports whether the broker was
// unavailable (status 0 or 5xx). Find it in any returned error with errors.As:
//
//	var se *selfauthority.Selfauthority_Error
//	if errors.As(err, &se) && se.Status() == 403 { ... }
//
// Unlike the Java exception, Error() never includes the body, because errors end up in
// logs. Profile responses are never attached as Body(), since they may carry secret values.
type Selfauthority_Error struct {
	message string
	status  int
	body    string
	cause   error
}

// new_error builds a Selfauthority_Error.
// status is the HTTP status, or 0 if no response was received; body is the response body
// if it is safe to keep, empty otherwise; cause is the underlying error, if any.
func new_error(message string, status int, body string, cause error) *Selfauthority_Error {
	return &Selfauthority_Error{message: message, status: status, body: body, cause: cause}
}

// Error returns the message, the HTTP status when there is one, and the cause.
func (e *Selfauthority_Error) Error() string {
	msg := e.message
	if e.status > 0 {
		msg += fmt.Sprintf(" (HTTP %d)", e.status)
	}
	if e.cause != nil {
		msg += ": " + e.cause.Error()
	}
	return msg
}

// Unwrap returns the underlying error, so errors.Is and errors.As can see through it.
func (e *Selfauthority_Error) Unwrap() error { return e.cause }

// Status returns the HTTP status of the failed call, or 0 if no response was received.
func (e *Selfauthority_Error) Status() int { return e.status }

// Body returns the response body of the failed call if it was safe to keep, otherwise "".
func (e *Selfauthority_Error) Body() string { return e.body }

// Is_outage reports whether err means the broker was unavailable: no response (status 0)
// or a server error (5xx). Every other failure is an answer, and fails closed.
func Is_outage(err error) bool {
	var se *Selfauthority_Error
	if errors.As(err, &se) {
		return se.status == 0 || se.status/100 == 5
	}
	return false
}

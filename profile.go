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
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
)

// Outcome is the result code Identity Plus attaches to a profile or an intent, by name, for
// example "OK_0001_Subject_anonymous_certificate_valid". The first seven characters are the
// short code ("OK_0001"); the prefix says what kind of result it is:
//   - OK_: the call succeeded;
//   - PB_: the call succeeded, but the certificate has a problem (revoked, expired, unknown...);
//   - ER_: the call itself failed.
//
// A string type, so codes added by the server later decode fine and classify by their prefix.
type Outcome string

const (
	OK_0000_Acknowledged                                                   Outcome = "OK_0000_Acknowledged"
	OK_0001_Subject_anonymous_certificate_valid                            Outcome = "OK_0001_Subject_anonymous_certificate_valid"
	OK_0002_Subject_anonymous_certificate_valid_and_user_uid_associated    Outcome = "OK_0002_Subject_anonymous_certificate_valid_and_user_uid_associated"
	OK_0100_Subject_user_successfully_associated_to_Identity_Plus_identity Outcome = "OK_0100_Subject_user_successfully_associated_to_Identity_Plus_identity"
	OK_0101_Subject_user_disassociated                                     Outcome = "OK_0101_Subject_user_disassociated"
	OK_0102_Subject_user_updated                                           Outcome = "OK_0102_Subject_user_updated"
	OK_0103_Identity_Plus_certificate_found_via_legacy_method              Outcome = "OK_0103_Identity_Plus_certificate_found_via_legacy_method"

	PB_0000_No_Identity_Plus_anonymous_certificate               Outcome = "PB_0000_No_Identity_Plus_anonymous_certificate"
	PB_0001_No_Identity_Plus_certificate_found_via_legacy_method Outcome = "PB_0001_No_Identity_Plus_certificate_found_via_legacy_method"
	PB_0002_Expired_Identity_Plus_anonymous_certificate          Outcome = "PB_0002_Expired_Identity_Plus_anonymous_certificate"
	PB_0003_Identity_Plus_anonymous_certificate_needs_validation Outcome = "PB_0003_Identity_Plus_anonymous_certificate_needs_validation"
	PB_0004_Revoked_Identity_Plus_anonymous_certificate          Outcome = "PB_0004_Revoked_Identity_Plus_anonymous_certificate"
	PB_0005_Intruder_Certificate                                 Outcome = "PB_0005_Intruder_Certificate"
	PB_0006_Unknown_Identity_Plus_anonymous_certificate          Outcome = "PB_0006_Unknown_Identity_Plus_anonymous_certificate"
	PB_0007_Crypto_Failure_package_was_tempered_with             Outcome = "PB_0007_Crypto_Failure_package_was_tempered_with"
	PB_0008_Authorization_Expired                                Outcome = "PB_0008_Authorization_Expired"

	ER_0000_Undetermined_error                                              Outcome = "ER_0000_Undetermined_error"
	ER_0001_Unknown_request_error                                           Outcome = "ER_0001_Unknown_request_error"
	ER_0002_No_such_operation_for_object                                    Outcome = "ER_0002_No_such_operation_for_object"
	ER_0003_Subject_user_name_is_already_associated                         Outcome = "ER_0003_Subject_user_name_is_already_associated"
	ER_0004_Subject_user_name_is_already_associated_to_a_different_identity Outcome = "ER_0004_Subject_user_name_is_already_associated_to_a_different_identity"
	ER_0005_Subject_user_name_was_never_associated                          Outcome = "ER_0005_Subject_user_name_was_never_associated"
	ER_0006_Return_URL_is_too_long                                          Outcome = "ER_0006_Return_URL_is_too_long"
	ER_0007_An_intrusion_was_already_reported_on_this_certificate           Outcome = "ER_0007_An_intrusion_was_already_reported_on_this_certificate"
	ER_0008_Error_Parsing_Request                                           Outcome = "ER_0008_Error_Parsing_Request"
	ER_0009_Request_Denied                                                  Outcome = "ER_0009_Request_Denied"
	ER_0010_Insufficient_Reference_Information                              Outcome = "ER_0010_Insufficient_Reference_Information"
	ER_0011_Incomplete_Message_Error                                        Outcome = "ER_0011_Incomplete_Message_Error"
	ER_0012_Expecting_Service_Agent                                         Outcome = "ER_0012_Expecting_Service_Agent"
	ER_1100_No_Identity_Plus_API_certificate_presented                      Outcome = "ER_1100_No_Identity_Plus_API_certificate_presented"
	ER_1101_Unknown_Identity_Plus_API_certificate                           Outcome = "ER_1101_Unknown_Identity_Plus_API_certificate"
	ER_1102_Expired_Identity_Plus_API_certificate                           Outcome = "ER_1102_Expired_Identity_Plus_API_certificate"
	ER_1103_Revoked_Identity_Plus_API_certificate                           Outcome = "ER_1103_Revoked_Identity_Plus_API_certificate"
	ER_1104_Number_of_connectable_identities_exceeded                       Outcome = "ER_1104_Number_of_connectable_identities_exceeded"
	ER_1105_Suspended_Identity_Plus_API_certificate                         Outcome = "ER_1105_Suspended_Identity_Plus_API_certificate"
	ER_1106_General_Identity_Plus_API_Problem                               Outcome = "ER_1106_General_Identity_Plus_API_Problem"
)

// Code returns the short code, for example "OK_0001".
func (o Outcome) Code() string {
	if len(o) >= 7 {
		return string(o[:7])
	}
	return string(o)
}

// Is_ok reports an OK_ outcome: the call succeeded.
func (o Outcome) Is_ok() bool { return strings.HasPrefix(string(o), "OK_") }

// Is_problem reports a PB_ outcome: the call succeeded, but the certificate has a problem.
func (o Outcome) Is_problem() bool { return strings.HasPrefix(string(o), "PB_") }

// Is_error reports an ER_ outcome: the call itself failed.
func (o Outcome) Is_error() bool { return strings.HasPrefix(string(o), "ER_") }

// Identity_Profile is the identity behind a client certificate, as one service sees it:
// Identity Plus answers in the context of the service asking, so the local account, the
// organization and the roles are those of that service. Never share profiles between services.
//
// Contains a secret (User_secret): String, GoString and LogValue redact it. A cached profile
// keeps it, so a store that must not hold it in clear (Redis, for example) should encrypt values.
type Identity_Profile struct {
	Outcome                  Outcome           `json:"outcome"`
	Local_user_name          string            `json:"local_user_name,omitempty"`
	Local_user_id            string            `json:"local_user_id,omitempty"`
	Organizational_reference string            `json:"organizational_reference,omitempty"`
	Organizational_name      string            `json:"organizational_name,omitempty"`
	Organizational_email     string            `json:"organizational_email,omitempty"`
	Service_roles            []string          `json:"service_roles,omitempty"`
	User_secret              string            `json:"user_secret,omitempty"`
	Trust_sponsors           []string          `json:"trust_sponsors,omitempty"`
	Sites_frequented         *big.Int          `json:"sites_frequented,omitempty"`
	Average_identity_age     *big.Int          `json:"average_identity_age,omitempty"`
	Max_identity_age         *big.Int          `json:"max_identity_age,omitempty"`
	Authorizing_certificate  *big.Int          `json:"authorizing_certificate,omitempty"` // serial of the certificate the profile is about
	Trust_score              json.Number       `json:"trust_score,omitempty"`             // a decimal, kept exactly as received
	Local_trust              *big.Int          `json:"local_trust,omitempty"`
	Local_intrusions         *big.Int          `json:"local_intrusions,omitempty"`
	Your_guarantees          []string          `json:"your_guarantees,omitempty"`
	Community_guarantees     []string          `json:"community_guarantees,omitempty"`
	Custom                   map[string]string `json:"custom,omitempty"`
}

// Is_terminal reports a final outcome: a problem that does not change on its own (revoked,
// expired, unknown, intruder and similar), as opposed to PB_0003, where the certificate only
// needs validation.
func (p *Identity_Profile) Is_terminal() bool {
	return p.Outcome.Is_problem() && p.Outcome.Code() != PB_0003_Identity_Plus_anonymous_certificate_needs_validation.Code()
}

// Is_cachable reports whether the profile may be cached: OK and problem outcomes describe the
// identity, error outcomes describe the call.
func (p *Identity_Profile) Is_cachable() bool {
	return p.Outcome.Is_ok() || p.Outcome.Is_problem()
}

// Is_privileged reports whether the identity means something to this service, through a bound
// local account, an organization or a service role. Privileged profiles are kept longer,
// refreshed in the background, and served during an outage of the broker.
func (p *Identity_Profile) Is_privileged() bool {
	present := func(s string) bool { return strings.TrimSpace(s) != "" }
	return present(p.Local_user_id) || present(p.Local_user_name) || present(p.Organizational_reference) || len(p.Service_roles) > 0
}

// String shows the profile with User_secret redacted. A value receiver, so the redaction
// applies whether an Identity_Profile or a *Identity_Profile is printed.
func (p Identity_Profile) String() string {
	type plain Identity_Profile // the same fields, without these methods (no recursion)
	copy := plain(p)
	if copy.User_secret != "" {
		copy.User_secret = "<redacted>"
	}
	return fmt.Sprintf("Identity_Profile%+v", copy)
}

// GoString redacts for %#v as well.
func (p Identity_Profile) GoString() string { return p.String() }

// LogValue redacts when a profile is logged with log/slog.
func (p Identity_Profile) LogValue() slog.Value { return slog.StringValue(p.String()) }

// ------------------------------------------------------------------ cached entries

// Backup_Identity_Profile is a profile as cached in the Perimeter_KV_Store: the profile and
// when it was received. Invalidations are kept apart (see Perimeter), never in the entry.
type Backup_Identity_Profile struct {
	Profile     *Identity_Profile `json:"profile"`
	Received_at int64             `json:"received_at"` // when the fetch started, Unix milliseconds
}

// Is_hot reports whether the entry is served as is: not invalidated, and either younger than
// the risk window or final (final outcomes do not change, and are kept until retention).
func (b *Backup_Identity_Profile) Is_hot(now int64, risk_window int64, cutoff int64) bool {
	if !b.is_valid(cutoff) {
		return false
	}
	return b.Profile.Is_terminal() || now-b.Received_at < risk_window
}

// Is_warm reports whether the entry is served while refreshed in the background: privileged,
// not invalidated, and younger than the async window.
func (b *Backup_Identity_Profile) Is_warm(now int64, async_window int64, cutoff int64) bool {
	return b.is_valid(cutoff) && now-b.Received_at < async_window && b.Profile.Is_privileged()
}

// Is_outage_fallback reports whether the entry may be served while the broker is unavailable:
// privileged and not invalidated; it is served until the store drops it (retention).
func (b *Backup_Identity_Profile) Is_outage_fallback(cutoff int64) bool {
	return b.is_valid(cutoff) && b.Profile.Is_privileged()
}

// is_valid: received after the last invalidation that applies to it.
func (b *Backup_Identity_Profile) is_valid(cutoff int64) bool {
	return b.Received_at > cutoff
}

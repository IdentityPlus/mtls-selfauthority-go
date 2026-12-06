/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Package selfauthority is the Go client for the Identity Plus REST API v2.
//
// This is version 3 of the Go client: it supersedes github.com/IdentityPlus/mtls-self-authority
// (versions 1 and 2, which use the REST API v1).
//
// It gives a Go workload an identity of its own (Selfauthority, the agent: enrollment,
// renewal, automatic rotation, mTLS connections that follow rotations), and lets a Go
// service find out who its clients are (Perimeter: identity profiles with caching,
// background refresh and outage fallback, intents, local account binding).
//
// Where IDs are kept and where validations are cached is pluggable: MTLS_ID_Wallet and
// Perimeter_KV_Store are interfaces, with a filesystem wallet and an in-memory store as
// defaults. Implement them to keep IDs or cached profiles anywhere else (Redis, a secret
// store, an encrypted file).
//
// This package is the Go counterpart of the Java library (libj) and follows its design
// and nomenclature:
//   - identity: the permanent thing; ID: the ephemeral document (certificate) pointing to it
//   - Selfauthority: the agent, which holds an ID and acts with it
//   - Perimeter: the service side, which validates clients
package selfauthority

// Default_broker is the identity broker used when none is given.
const Default_broker = "identity.plus"

// Version is the version of this library (and of the selfauthority CLI built from it).
const Version = "3.0.0"

// Api_version is the Identity Plus REST API version this library connects to.
// The endpoints are https://selfauthority.<broker>/api/rest/v2 and https://perimeter.<broker>/api/rest/v2.
const Api_version = "v2"

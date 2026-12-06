/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package selfauthority

// MTLS_ID_Wallet is where an agent keeps its ID between uses. The default,
// Filesystem_ID_Wallet, keeps it on disk; implement this interface to keep it anywhere
// else: in memory, an encrypted file, a secret store, Redis.
//
// Every agent is fully independent in the identity lifecycle: it enrolls, rotates and is
// revoked on its own. Wherever the IDs are kept:
//   - each agent has its own name, unique within the service (for example service-worker-1,
//     service-worker-2). Agents sharing a name replace each other's IDs: a rotation by one
//     revokes the certificate the other is using;
//   - each agent's ID is stored under its own key (in a shared store, keyed by the agent
//     name) and is only ever loaded by that agent.
//
// Implementations must be safe for use by several goroutines.
type MTLS_ID_Wallet interface {
	// Name is the name the identity is issued under. Agents choose theirs: it is sent when
	// enrolling, so it must be known up front. Services get theirs from Identity Plus, with the
	// issued ID: it may be "" until an ID has been loaded or saved.
	Name() string

	// Load returns the stored ID, or nil and no error if none has been stored yet.
	Load() (*MTLS_ID, error)

	// Save stores the ID, replacing any previous one. It is called before the ID is used for
	// the first time, so it must be durable when it returns: Identity Plus revokes the previous
	// certificate as soon as the new one is used, and an ID lost after that point cannot be
	// recovered. If Save returns an error, the previous ID stays in use.
	Save(id *MTLS_ID) error
}

// MTLS_Service_ID_Wallet is where a service keeps its service ID and the trust chain between
// uses. The default, Filesystem_Service_ID_Wallet, keeps them on disk, in the CLI layout.
//
// There is one service ID per service: it identifies the service endpoint (for example the
// load balancer), while each worker behind it has its own agent ID (MTLS_ID_Wallet). The
// service ID is issued through an agent of the service; rotate it from a single agent, so
// that rotations do not replace each other.
//
// The service name (Name) is configured in Identity Plus and arrives with the issued ID.
type MTLS_Service_ID_Wallet interface {
	MTLS_ID_Wallet

	// Load_trust_chain returns the stored trust chain (PEM), or "" and no error if none has
	// been stored yet.
	Load_trust_chain() (string, error)

	// Save_trust_chain stores the trust chain: the certificates of the authorities that issue
	// client IDs, for the service to validate the clients it receives. Replaces any previous
	// one. The caller has already checked that it holds valid certificates.
	Save_trust_chain(pem string) error
}

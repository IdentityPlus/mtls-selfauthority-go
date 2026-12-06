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
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"math/big"
	"time"
)

// MTLS_ID is an ID issued by Identity Plus: an X.509 certificate with its private key, as a
// password-protected PKCS#12 bundle, plus the certificate chain and private key PEM
// encoded. Used both for agent IDs and for service IDs; kept in an MTLS_ID_Wallet.
//
// The Go library presents the PEM pair (Go's standard library does not read PKCS#12);
// the PKCS#12 bundle and its password are kept so the wallet layout stays the same as the
// CLI's and libj's.
//
// Contains secret material: String, GoString and LogValue redact it, so fmt and slog never
// print the secrets. Treat an MTLS_ID as read-only once received.
type MTLS_ID struct {
	Name        string `json:"name"`        // the name the identity was issued for
	P12         []byte `json:"p12"`         // the identity in PKCS#12 format (base64 on the wire)
	Password    string `json:"password"`    // password for the PKCS#12 bundle
	Certificate []byte `json:"certificate"` // PEM encoded certificate chain (base64 on the wire)
	Private_key []byte `json:"private_key"` // PEM encoded private key (base64 on the wire)
	Error       string `json:"error"`       // error reported by the server; empty on success
}

// Issued reports whether this carries an ID and no error: the call issued a new ID.
// Safe to call on a nil *MTLS_ID.
func (id *MTLS_ID) Issued() bool {
	return id != nil && id.Error == "" && len(id.P12) > 0
}

// Tls_certificate returns the ID as a tls.Certificate, ready to present on a connection,
// with its Leaf parsed.
func (id *MTLS_ID) Tls_certificate() (tls.Certificate, error) {
	if id == nil {
		return tls.Certificate{}, fmt.Errorf("no identity")
	}

	cert, err := tls.X509KeyPair(id.Certificate, id.Private_key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("unable to use the identity %s: %w", id.Name, err)
	}

	if cert.Leaf == nil { // set automatically from Go 1.23 on
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("unable to read the certificate of %s: %w", id.Name, err)
		}
		cert.Leaf = leaf
	}

	return cert, nil
}

// X509_certificate returns the ID's own certificate (the first one of the chain).
func (id *MTLS_ID) X509_certificate() (*x509.Certificate, error) {
	cert, err := id.Tls_certificate()
	if err != nil {
		return nil, err
	}
	return cert.Leaf, nil
}

// Serial_number returns the serial number of the certificate, as Identity Plus refers to it.
func (id *MTLS_ID) Serial_number() (*big.Int, error) {
	cert, err := id.X509_certificate()
	if err != nil {
		return nil, err
	}
	return cert.SerialNumber, nil
}

// Not_after returns when the certificate expires.
func (id *MTLS_ID) Not_after() (time.Time, error) {
	cert, err := id.X509_certificate()
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// String returns the name, certificate size and error; secret fields are shown as <redacted>.
// A value receiver, so the redaction applies whether an MTLS_ID or a *MTLS_ID is printed.
func (id MTLS_ID) String() string {
	return fmt.Sprintf("MTLS_ID[name=%s, certificate=%d bytes, p12=%s, private_key=%s, password=%s, error=%s]",
		id.Name, len(id.Certificate), redacted(len(id.P12) > 0), redacted(len(id.Private_key) > 0), redacted(id.Password != ""), id.Error)
}

// GoString redacts for %#v as well.
func (id MTLS_ID) GoString() string { return id.String() }

// LogValue redacts when an MTLS_ID is logged with log/slog.
func (id MTLS_ID) LogValue() slog.Value { return slog.StringValue(id.String()) }

func redacted(present bool) string {
	if present {
		return "<redacted>"
	}
	return "none"
}

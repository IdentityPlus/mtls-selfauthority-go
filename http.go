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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"
)

// http_timeout bounds every call to Identity Plus, as in libj.
const http_timeout = 40 * time.Second

// max_response_size caps how much of a response body is read.
const max_response_size = 16 << 20

// HTTP_Response is the response of a call made with the agent ID, whatever its status.
// The body has been read in full and the connection released.
type HTTP_Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Is_success reports a 2xx status.
func (r *HTTP_Response) Is_success() bool {
	return r.Status/100 == 2
}

// new_http_client returns a client and its transport on the given TLS configuration: the
// standard transport settings (proxy from the environment, connection pooling, HTTP/2), the
// 40 second timeout, and redirects never followed. Identity Plus uses 302 as a status in a few
// places, and libj's client does not follow redirects either.
func new_http_client(tls_config *tls.Config) (*http.Client, *http.Transport) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tls_config

	client := &http.Client{
		Transport: transport,
		Timeout:   http_timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // hand the 3xx back to the caller
		},
	}

	return client, transport
}

// send makes a request and reads the response, whatever its status.
//
// A failure to get a response is a Selfauthority_Error with status 0 (an outage), except
// when the context was cancelled or timed out by the caller: that is the caller's decision,
// returned as the context's error. Only the method and URL are logged, never the body or the
// headers: they may carry tokens or keys.
func send(ctx context.Context, client *http.Client, method string, target string, body []byte, headers map[string]string) (*HTTP_Response, error) {
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}

	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, fmt.Errorf("invalid request %s %s: %w", method, target, err)
	}

	for k, v := range headers {
		request.Header.Set(k, v)
	}
	if request.Header.Get("Content-Type") == "" {
		request.Header.Set("Content-Type", "application/json")
	}

	slog.Debug("Identity Plus call", "method", method, "url", target)

	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("call to %s abandoned: %w", target, ctx.Err())
		}
		return nil, new_error("Error during HTTPS call to "+target, 0, "", err)
	}
	defer response.Body.Close()

	data, err := io.ReadAll(io.LimitReader(response.Body, max_response_size))
	if err != nil {
		return nil, new_error("Error reading the response from "+target, 0, "", err)
	}

	return &HTTP_Response{Status: response.StatusCode, Header: response.Header, Body: data}, nil
}

// trust_pool returns the system's certificate authorities plus those in the given PEM files.
// A file that cannot be read, or holds no certificate, is an error: a misconfigured trust
// store should fail at start, not on the first call.
func trust_pool(pem_files []string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	for _, path := range pem_files {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("unable to read the trust store %s: %w", path, err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in the trust store %s", path)
		}
	}

	return pool, nil
}

// segment escapes a value for use as one URL path segment.
func segment(value string) string {
	return url.PathEscape(value)
}

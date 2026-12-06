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
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
)

// Selfauthority is an agent: a worker that holds an ID issued by Identity Plus and acts with it.
// It covers the identity lifecycle, against the selfauthority host (selfauthority.<broker>):
// enrolling, renewing and updating the agent ID, assisting other agents to enroll, and
// managing the agents of the same selfauthority.
//
//	agent, err := selfauthority.Provision(ctx, wallet, "", nil, func() (string, error) {
//	        return os.Getenv("IDP_AUTOPROVISIONING_TOKEN"), nil   // only read when the wallet is empty
//	})
//	http_client := agent.Mtls_http_client()   // presents the agent ID, follows rotations
//
// The agent ID lives in an MTLS_ID_Wallet. A new ID is always saved to the wallet before it
// is used, because Identity Plus revokes the previous certificate once the new one is used.
// Mtls_http_client and Mtls_tls_config make the agent ID available to any other mTLS
// connection, and present the new ID after each rotation without being rebuilt.
//
// Access control (validating the clients of a service) is in Perimeter, which acts through an
// agent. The library never revokes its own agent ID: cleaning up agents is the orchestrator's job.
//
// Errors from calls to Identity Plus are (or wrap) *Selfauthority_Error; local failures (the
// wallet, the trust store) are plain errors. A Selfauthority is safe for use by several
// goroutines.
type Selfauthority struct {
	wallet MTLS_ID_Wallet
	broker string

	mtls_id     atomic.Pointer[MTLS_ID]         // the ID in use; nil until enrolled or loaded
	certificate atomic.Pointer[tls.Certificate] // the same ID, ready for handshakes

	secure_tls         *tls.Config
	secure_transport   *http.Transport
	secure_http        *http.Client
	insecure_transport *http.Transport // TLS without a client certificate (the server is still verified)
	insecure_http      *http.Client

	rotation_mu sync.Mutex // one rotation at a time: enrollment, renewal, update, service ID

	auto autorotation // automatic rotation and rotation listeners (rotation.go)
}

// New_selfauthority returns an agent, with the ID found in the wallet if there is one. If the
// wallet is empty, the agent has no ID until Enroll; Provision does both in one call.
//
// broker is the identity broker domain ("" for Default_broker). trust_store lists PEM files
// with additional certificate authorities to trust for the broker's servers, on top of the
// system ones (nil for none).
func New_selfauthority(wallet MTLS_ID_Wallet, broker string, trust_store []string) (*Selfauthority, error) {
	if wallet == nil {
		return nil, errors.New("the agent wallet must be specified")
	}
	if strings.TrimSpace(broker) == "" {
		broker = Default_broker
	}

	pool, err := trust_pool(trust_store)
	if err != nil {
		return nil, err
	}

	s := &Selfauthority{wallet: wallet, broker: broker}

	s.secure_tls = &tls.Config{
		RootCAs:              pool,
		MinVersion:           tls.VersionTLS12,
		GetClientCertificate: s.present, // asked on every handshake: this is what follows rotations
	}
	s.secure_http, s.secure_transport = new_http_client(s.secure_tls)
	s.insecure_http, s.insecure_transport = new_http_client(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})

	stored, err := wallet.Load()
	if err != nil {
		return nil, fmt.Errorf("unable to load the agent identity %q: %w", wallet.Name(), err)
	}
	if stored != nil {
		if err := s.use(stored); err != nil {
			return nil, err
		}
	}

	return s, nil
}

// Provision returns an agent with an ID: the one in the wallet, or a new one enrolled with a
// token from token_supplier, which is only called when the wallet is empty. The wallet's name
// is the agent name: it must be unique within the service.
//
// Enrollment tokens are single use: a worker that enrolled before with a wallet that did not
// survive (for example a container without a volume) needs a new token.
func Provision(ctx context.Context, wallet MTLS_ID_Wallet, broker string, trust_store []string, token_supplier func() (string, error)) (*Selfauthority, error) {
	agent, err := New_selfauthority(wallet, broker, trust_store)
	if err != nil {
		return nil, err
	}
	if agent.Has_id() {
		return agent, nil
	}

	token := ""
	if token_supplier != nil {
		if token, err = token_supplier(); err != nil {
			return nil, fmt.Errorf("unable to obtain the enrollment token for %q: %w", wallet.Name(), err)
		}
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("the wallet %q holds no ID and no enrollment token was provided", wallet.Name())
	}

	if _, err := agent.Enroll(ctx, token); err != nil {
		return nil, fmt.Errorf("enrollment failed for %q; enrollment tokens are single use: if this worker "+
			"enrolled before with a non-persistent wallet, it needs a new token (redeploy): %w", wallet.Name(), err)
	}

	return agent, nil
}

// ------------------------------------------------------------------ identity

// Has_id reports whether the agent has an ID, loaded from the wallet or enrolled.
func (s *Selfauthority) Has_id() bool {
	return s.mtls_id.Load() != nil
}

// Mtls_id returns the agent ID in use, or nil if there is none yet. It contains secret material.
func (s *Selfauthority) Mtls_id() *MTLS_ID {
	return s.mtls_id.Load()
}

// Enroll enrolls this agent with a single-use autoprovisioning token, under the wallet's name.
// The new ID is saved to the wallet, then used.
func (s *Selfauthority) Enroll(ctx context.Context, autoprovisioning_token string) (*MTLS_ID, error) {
	id, err := s.enroll(ctx, autoprovisioning_token)
	if err != nil {
		return nil, err
	}
	s.notify(AGENT, id) // after the rotation lock is released
	return id, nil
}

// Renew renews the agent ID now, whether it is due or not. The new ID is saved to the wallet,
// then used. Returns nil and no error if Identity Plus did not issue one.
func (s *Selfauthority) Renew(ctx context.Context) (*MTLS_ID, error) {
	return s.rotate_agent_id(ctx, "renew")
}

// Update renews the agent ID only if Identity Plus considers it due. The new ID is saved to the
// wallet, then used. Returns nil and no error if no renewal was needed.
func (s *Selfauthority) Update(ctx context.Context) (*MTLS_ID, error) {
	return s.rotate_agent_id(ctx, "update")
}

// Assist_enroll creates a single-use autoprovisioning token another agent can enroll with, for
// the service service_domain: this agent's own service or one it has administrative rights on.
// The domain must be named: Identity Plus does not accept "this" here.
func (s *Selfauthority) Assist_enroll(ctx context.Context, service_domain string) (string, error) {
	service_domain = strings.TrimSpace(service_domain)
	if service_domain == "" || service_domain == "this" {
		return "", errors.New("the service domain must be named: Identity Plus does not accept \"this\" for assisted enrollment")
	}

	response, err := s.Mtls_http_call(ctx, http.MethodPost, s.Endpoint()+"/service/"+segment(service_domain)+"/assist", nil, nil)
	if err != nil {
		return "", err
	}
	if !response.Is_success() {
		return "", new_error("Unable to assist "+service_domain, response.Status, string(response.Body), nil)
	}

	var enrollment struct {
		Autoprovisioning_token string `json:"autoprovisioning_token"`
	}
	if err := json.Unmarshal(response.Body, &enrollment); err != nil || enrollment.Autoprovisioning_token == "" {
		return "", new_error("No autoprovisioning token in the response", response.Status, "", err) // never the body: it holds the token
	}

	return enrollment.Autoprovisioning_token, nil
}

// ------------------------------------------------------------------ calls returning the raw body, as in the CLI

// Connection_type asks Identity Plus how it sees this connection: with the agent ID if there is
// one, falling back to a connection without a client certificate if that call gets no answer.
func (s *Selfauthority) Connection_type(ctx context.Context) (string, error) {
	target := s.Endpoint() + "/session/connection-type"

	if s.Has_id() {
		response, err := send(ctx, s.secure_http, http.MethodGet, target, nil, nil)
		if err == nil {
			return raw_body(response, "Unable to get the connection type")
		}
		slog.Debug("mTLS connection-type call failed, retrying without client certificate", "error", err)
	}

	response, err := send(ctx, s.insecure_http, http.MethodGet, target, nil, nil)
	if err != nil {
		return "", err
	}
	return raw_body(response, "Unable to get the connection type")
}

// Service_ui_details returns what Identity Plus shows about a service on its pages (name, handle,
// URL), as the response body. Needs no ID.
func (s *Selfauthority) Service_ui_details(ctx context.Context, domain string) (string, error) {
	response, err := send(ctx, s.insecure_http, http.MethodGet, s.Endpoint()+"/service/"+segment(domain)+"/ui-details", nil, nil)
	if err != nil {
		return "", err
	}
	return raw_body(response, "Unable to get the details of "+domain)
}

// Agents returns the agents of this agent's selfauthority, as the response body.
func (s *Selfauthority) Agents(ctx context.Context) (string, error) {
	return s.raw_call(ctx, http.MethodGet, "/selfauthority/this/agents", "Unable to list the agents")
}

// Revoke revokes the ID of another agent of this selfauthority.
func (s *Selfauthority) Revoke(ctx context.Context, agent_name string) (string, error) {
	return s.raw_call(ctx, http.MethodPost, "/agent/"+segment(agent_name)+"/revoke", "Unable to revoke "+agent_name)
}

// Lock locks another agent of this selfauthority: its ID is refused until it is cleared.
func (s *Selfauthority) Lock(ctx context.Context, agent_name string) (string, error) {
	return s.raw_call(ctx, http.MethodPost, "/agent/"+segment(agent_name)+"/lock", "Unable to lock "+agent_name)
}

// Clear clears a lock on another agent of this selfauthority.
func (s *Selfauthority) Clear(ctx context.Context, agent_name string) (string, error) {
	return s.raw_call(ctx, http.MethodPost, "/agent/"+segment(agent_name)+"/clear", "Unable to clear "+agent_name)
}

// ------------------------------------------------------------------ mTLS for everyone

// Mtls_http_client returns an http.Client that presents the agent ID, including after
// rotations; safe to keep and share. It does not follow redirects.
func (s *Selfauthority) Mtls_http_client() *http.Client {
	return s.secure_http
}

// Mtls_tls_config returns a TLS configuration that presents the agent ID, including after
// rotations, for other clients: gRPC, database drivers, and so on. Each call returns a copy,
// so changes by the caller do not affect the agent.
func (s *Selfauthority) Mtls_tls_config() *tls.Config {
	return s.secure_tls.Clone()
}

// Mtls_http_call calls any URL with the agent ID; Content-Type defaults to application/json.
// Returns the response whatever its status; a failure to get one is a Selfauthority_Error
// with status 0. Neither the body nor the headers are logged.
func (s *Selfauthority) Mtls_http_call(ctx context.Context, method string, target string, body []byte, headers map[string]string) (*HTTP_Response, error) {
	if !s.Has_id() {
		return nil, errors.New("no agent identity: enroll first")
	}
	return send(ctx, s.secure_http, method, target, body, headers)
}

// Endpoint returns the base URL of the selfauthority v2 API: https://selfauthority.<broker>/api/rest/v2.
func (s *Selfauthority) Endpoint() string {
	return "https://selfauthority." + s.broker + "/api/rest/" + Api_version
}

// Broker returns the identity broker domain.
func (s *Selfauthority) Broker() string {
	return s.broker
}

// ------------------------------------------------------------------ internals

// rotate_agent_id asks Identity Plus for a new agent ID ("renew" or "update") and, if one is
// issued, saves and uses it, then notifies the listeners.
func (s *Selfauthority) rotate_agent_id(ctx context.Context, verb string) (*MTLS_ID, error) {
	id, err := s.request_agent_id(ctx, verb)
	if err != nil {
		return nil, err
	}

	// listeners are called after the rotation lock is released, so they may call the agent
	if !id.Issued() {
		s.notify(AGENT_NOOP, id)
		return nil, nil
	}
	s.notify(AGENT, id)
	return id, nil
}

// request_agent_id does the rotation under the rotation lock. A 2xx response without an ID
// means nothing was due, and is returned as is; any other status is an error, so a revoked or
// locked agent is not mistaken for "not due".
func (s *Selfauthority) request_agent_id(ctx context.Context, verb string) (*MTLS_ID, error) {
	s.rotation_mu.Lock()
	defer s.rotation_mu.Unlock()

	response, err := s.Mtls_http_call(ctx, http.MethodPost, s.Endpoint()+"/agent/this/"+verb+"?format=json", nil, nil)
	if err != nil {
		return nil, err
	}

	id, err := decode_mtls_id(response)
	if err != nil {
		return nil, err
	}

	if !id.Issued() {
		if !response.Is_success() {
			return nil, new_error("Agent ID "+verb+" failed: "+not_issued_reason(id), response.Status, "", nil)
		}
		slog.Info("Agent ID was not rotated", "agent", s.wallet.Name(), "reason", id.Error)
		return id, nil
	}

	if err := s.activate_agent(id); err != nil {
		return nil, err
	}
	return id, nil
}

// enroll does the enrollment under the rotation lock.
func (s *Selfauthority) enroll(ctx context.Context, autoprovisioning_token string) (*MTLS_ID, error) {
	s.rotation_mu.Lock()
	defer s.rotation_mu.Unlock()

	body, err := json.Marshal(map[string]string{"autoprovisioning_token": autoprovisioning_token})
	if err != nil {
		return nil, err
	}

	response, err := send(ctx, s.insecure_http, http.MethodPost, s.Endpoint()+"/agent/"+segment(s.wallet.Name())+"/enroll?format=json", body, nil)
	if err != nil {
		return nil, err
	}

	id, err := decode_mtls_id(response)
	if err != nil {
		return nil, err
	}
	if !id.Issued() {
		return nil, new_error("Agent enrollment failed: "+not_issued_reason(id), response.Status, "", nil)
	}

	if err := s.activate_agent(id); err != nil {
		return nil, err
	}
	return id, nil
}

// activate_agent saves the new agent ID, then uses it. Save first: Identity Plus revokes the
// previous certificate once the new one is used. If the save fails, the previous ID stays in use.
func (s *Selfauthority) activate_agent(id *MTLS_ID) error {
	if _, err := id.Tls_certificate(); err != nil { // never save an ID that cannot be presented
		return err
	}
	if err := s.wallet.Save(id); err != nil {
		return fmt.Errorf("unable to save the identity for %q; the previous identity stays in use: %w", s.wallet.Name(), err)
	}
	if err := s.use(id); err != nil {
		return err
	}

	// pooled connections were opened with the previous certificate: close the idle ones so
	// the next request opens a new connection, presenting the new ID. Connections in use
	// keep their certificate until they are released.
	s.secure_transport.CloseIdleConnections()
	return nil
}

// use presents the ID from the next handshake on.
func (s *Selfauthority) use(id *MTLS_ID) error {
	certificate, err := id.Tls_certificate()
	if err != nil {
		return err
	}
	s.certificate.Store(&certificate)
	s.mtls_id.Store(id) // after the certificate, so Has_id means the ID is ready to present
	return nil
}

// present is the TLS client certificate callback: the current ID, or none.
func (s *Selfauthority) present(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if certificate := s.certificate.Load(); certificate != nil {
		return certificate, nil
	}
	return &tls.Certificate{}, nil // no certificate: the server decides
}

// raw_call makes a call with the agent ID and returns the body, or an error with the body for
// a non-2xx status.
func (s *Selfauthority) raw_call(ctx context.Context, method string, path string, failure string) (string, error) {
	response, err := s.Mtls_http_call(ctx, method, s.Endpoint()+path, nil, nil)
	if err != nil {
		return "", err
	}
	return raw_body(response, failure)
}

// raw_body returns the body of a 2xx response, or an error carrying it.
func raw_body(response *HTTP_Response, failure string) (string, error) {
	if !response.Is_success() {
		return "", new_error(failure, response.Status, string(response.Body), nil)
	}
	return string(response.Body), nil
}

// decode_mtls_id reads the ID in a response. A server error (5xx) or an unreadable body is an
// error; the body is attached only for non-2xx responses, since a 2xx one may hold key material.
func decode_mtls_id(response *HTTP_Response) (*MTLS_ID, error) {
	if response.Status/100 == 5 {
		return nil, new_error("Broker error", response.Status, string(response.Body), nil)
	}

	var id MTLS_ID
	if err := json.Unmarshal(response.Body, &id); err != nil {
		body := ""
		if !response.Is_success() {
			body = string(response.Body)
		}
		return nil, new_error("Unreadable response", response.Status, body, err)
	}
	return &id, nil
}

// not_issued_reason is the server's explanation for a response without an ID.
func not_issued_reason(id *MTLS_ID) string {
	if id.Error != "" {
		return id.Error
	}
	return "no ID in the response"
}

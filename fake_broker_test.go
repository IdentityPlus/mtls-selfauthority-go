/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Test infrastructure, shared by every test in the package: a fake Identity Plus broker (its own
// CA, a TLS server for selfauthority.broker.test, and the v2 endpoints the library calls),
// fixtures, and helpers. Only the *_test.go files use it; it is never part of a build.
package selfauthority

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// ------------------------------------------------------------------ fixtures

// test_id returns an issued ID with a real self-signed certificate and key, as Identity Plus
// would deliver it (the p12 content is not parsed by the Go library, so any bytes do).
func test_id(t *testing.T, name string, serial int64) *MTLS_ID {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	key_der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return &MTLS_ID{
		Name:        name,
		P12:         []byte("p12-of-" + name),
		Password:    "secret-" + name,
		Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Private_key: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key_der}),
	}
}

// ------------------------------------------------------------------ the fake broker
// test_broker plays Identity Plus on selfauthority.broker.test: its own CA, a server certificate,
// and the v2 agent endpoints, issuing real client certificates signed by its CA.
type test_broker struct {
	t          *testing.T
	ca         *x509.Certificate
	ca_key     *ecdsa.PrivateKey
	ca_file    string // PEM of the CA, for the client's trust store
	server     *httptest.Server
	mux        *http.ServeMux // routes; tests may add more
	mu         sync.Mutex
	serial     int64
	presented  []int64 // serial numbers presented on mTLS calls, in order
	update_due bool
	redirected bool // set if a redirect target is ever reached
	rotations  int  // calls to update and renew
}

func new_test_broker(t *testing.T) *test_broker {
	t.Helper()
	b := &test_broker{t: t, serial: 1000}

	// the CA
	b.ca_key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca_template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Identity Plus CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, _ := x509.CreateCertificate(rand.Reader, ca_template, ca_template, &b.ca_key.PublicKey, b.ca_key)
	b.ca, _ = x509.ParseCertificate(der)
	b.ca_file = filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(b.ca_file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)

	// the server certificate
	server_cert, server_key := b.sign(2, "selfauthority.broker.test", x509.ExtKeyUsageServerAuth, "perimeter.broker.test")
	server_pair, err := tls.X509KeyPair(server_cert, server_key)
	if err != nil {
		t.Fatal(err)
	}

	clients := x509.NewCertPool()
	clients.AddCert(b.ca)

	b.mux = http.NewServeMux()
	mux := b.mux
	mux.HandleFunc("POST /api/rest/v2/agent/{name}/enroll", b.enroll)
	mux.HandleFunc("POST /api/rest/v2/agent/this/update", b.rotate(true))
	mux.HandleFunc("POST /api/rest/v2/agent/this/renew", b.rotate(false))
	mux.HandleFunc("GET /api/rest/v2/selfauthority/this/agents", b.agents)
	mux.HandleFunc("POST /api/rest/v2/agent/{name}/lock", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	mux.HandleFunc("POST /api/rest/v2/agent/{name}/revoke", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"You are not authorized to make changes to this agent"}`))
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.redirected = true
		b.mu.Unlock()
	})

	b.server = httptest.NewUnstartedServer(mux)
	b.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{server_pair},
		ClientAuth:   tls.VerifyClientCertIfGiven, // enroll comes without a certificate
		ClientCAs:    clients,
	}
	b.server.StartTLS()
	t.Cleanup(b.server.Close)
	return b
}

// sign issues a certificate signed by the CA, returning PEM certificate (with the CA) and key.
func (b *test_broker) sign(serial int64, name string, usage x509.ExtKeyUsage, other_names ...string) ([]byte, []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     append([]string{name}, other_names...),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(12 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, b.ca, &key.PublicKey, b.ca_key)
	if err != nil {
		b.t.Fatal(err)
	}
	key_der, _ := x509.MarshalECPrivateKey(key)
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.ca.Raw})...)
	return chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key_der})
}

// issue answers with a new X509_Bundle, as Agent_Handler.deliver does.
func (b *test_broker) issue(w http.ResponseWriter, name string) {
	b.mu.Lock()
	b.serial++
	serial := b.serial
	b.mu.Unlock()

	cert, key := b.sign(serial, name, x509.ExtKeyUsageClientAuth)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{
		"name": name, "p12": []byte("p12"), "password": "pw", "certificate": cert, "private_key": key,
	})
}

func (b *test_broker) enroll(w http.ResponseWriter, r *http.Request) {
	var e struct {
		Autoprovisioning_token string `json:"autoprovisioning_token"`
	}
	json.NewDecoder(r.Body).Decode(&e)
	if e.Autoprovisioning_token != "good-token" {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"Intent authorization expired or not granted"}`))
		return
	}
	b.issue(w, r.PathValue("name"))
}

func (b *test_broker) rotate(if_needed bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b.mu.Lock()
		due := b.update_due
		b.rotations++
		b.mu.Unlock()
		if if_needed && !due {
			w.Write([]byte(`{"error":"no change: worker-1 expires in 80 days (88%)"}`)) // 200, as the server does
			return
		}
		b.issue(w, r.TLS.PeerCertificates[0].Subject.CommonName)
	}
}

func (b *test_broker) agents(w http.ResponseWriter, r *http.Request) {
	if len(r.TLS.PeerCertificates) == 0 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	b.mu.Lock()
	b.presented = append(b.presented, r.TLS.PeerCertificates[0].SerialNumber.Int64())
	b.mu.Unlock()
	w.Write([]byte(`[{"name":"worker-1"}]`))
}

func (b *test_broker) last_presented() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.presented) == 0 {
		return 0
	}
	return b.presented[len(b.presented)-1]
}

// connect points an agent's transports at the fake broker, whatever host name is asked for.
func (b *test_broker) connect(s *Selfauthority) {
	address := b.server.Listener.Addr().String()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	s.secure_transport.DialContext = dial
	s.insecure_transport.DialContext = dial
	s.secure_transport.Proxy = nil // straight to the fake broker, even where HTTPS_PROXY is set
	s.insecure_transport.Proxy = nil
}

// provision is Provision, connected to the fake broker before enrolling.
func (b *test_broker) provision(wallet MTLS_ID_Wallet, token string) (*Selfauthority, error) {
	agent, err := New_selfauthority(wallet, "broker.test", []string{b.ca_file})
	if err != nil {
		return nil, err
	}
	b.connect(agent)
	if !agent.Has_id() {
		if _, err := agent.Enroll(context.Background(), token); err != nil {
			return nil, err
		}
	}
	return agent, nil
}

// ------------------------------------------------------------------ rotation helpers

// event_log collects rotation events, safe for use from the rotation goroutine.
type event_log struct {
	mu     sync.Mutex
	events []Rotation_Event
}

func (l *event_log) listener(event Rotation_Event, _ *MTLS_ID) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *event_log) count(event Rotation_Event) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.events {
		if e == event {
			n++
		}
	}
	return n
}

// eventually polls a condition, for things that happen on the rotation goroutine.
func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (b *test_broker) set_due(due bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.update_due = due
}

func (b *test_broker) rotation_calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rotations
}

// enrolled returns an agent enrolled on the fake broker, with an event log registered first.
func enrolled(t *testing.T, b *test_broker) (*Selfauthority, *event_log) {
	t.Helper()
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := New_selfauthority(wallet, "broker.test", []string{b.ca_file})
	if err != nil {
		t.Fatal(err)
	}
	b.connect(agent)

	log := &event_log{}
	agent.On_rotation(log.listener)
	if _, err := agent.Enroll(context.Background(), "good-token"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.Close() })
	return agent, log
}

// ------------------------------------------------------------------ interactive sessions

// fake_sessions mirrors Session_Handler on the fake broker.
type fake_sessions struct {
	mu            sync.Mutex
	solution      string
	solved        bool
	email         string
	code          string
	authenticated bool
	known_emails  map[string]bool
	waits         int // wait-for-authorization calls
	authorize_on  int // the wait call on which the "scan" happens (0: never)
}

const fake_qr = "1110111;1010101;1110111;0000000;1011101" // 5 rows, so the last line has a single row

func (b *test_broker) add_sessions(f *fake_sessions) {
	salt := "s4lt"
	base := "/api/rest/v2/session/"

	b.mux.HandleFunc("POST "+base+"create", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(f.solution + salt))
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{
			"id": "sess-1", "status": "unknown", "authorization_url": "https://selfauthority.broker.test/authorize/sess-1",
			"authorization_qr_code": fake_qr, "intent_type": "enroll",
			"challenge": map[string]any{"challenge": hex.EncodeToString(sum[:]), "length": 6, "salt": salt},
		})
	})

	b.mux.HandleFunc("POST "+base+"{id}/authorize-with-email", func(w http.ResponseWriter, r *http.Request) {
		var a challenge_answer
		json.NewDecoder(r.Body).Decode(&a)
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.solved && a.Result != f.solution {
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"error":"Wrong answer"}`))
			return
		}
		f.solved = true
		if a.Email_address != "" {
			f.email, f.code = a.Email_address, "12345678"
			json.NewEncoder(w).Encode(map[string]any{"id": "sess-1", "status": "awaiting_proof_of_email", "code_hint": "12"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "sess-1", "status": "proof_of_work"})
	})

	b.mux.HandleFunc("POST "+base+"{id}/verify-email", func(w http.ResponseWriter, r *http.Request) {
		var a challenge_answer
		json.NewDecoder(r.Body).Decode(&a)
		f.mu.Lock()
		defer f.mu.Unlock()
		if a.Result != f.code {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"Email verification failed"}`))
			return
		}
		status := "new_selfauthority"
		if f.known_emails[f.email] {
			status, f.authenticated = "authenticated", true
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "sess-1", "status": status})
	})

	b.mux.HandleFunc("POST "+base+"{id}/sign-up", func(w http.ResponseWriter, r *http.Request) {
		var s struct {
			Name         string `json:"name"`
			Tos_accepted bool   `json:"tos_accepted"`
		}
		json.NewDecoder(r.Body).Decode(&s)
		if !s.Tos_accepted {
			w.WriteHeader(http.StatusFound)
			return
		}
		f.mu.Lock()
		f.authenticated = true
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"id": "sess-1", "status": "authenticated"})
	})

	b.mux.HandleFunc("GET "+base+"{id}/wait-for-authorization", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.waits++
		if f.authorize_on > 0 && f.waits >= f.authorize_on {
			f.authenticated = true
		}
		if !f.authenticated {
			w.WriteHeader(http.StatusFound) // "10s keep-alive exceeded"
			w.Write([]byte(`{"error":"10s keep-alive exceeded"}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "sess-1", "status": "authenticated"})
	})

	b.mux.HandleFunc("GET "+base+"{id}/get-token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !f.authenticated {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"error":"Session probably expired"}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"autoprovisioning_token":"good-token"}`))
	})
}

// new_agent returns an agent without an ID, connected to the fake broker.
func new_agent(t *testing.T, b *test_broker) *Selfauthority {
	t.Helper()
	wallet, _ := Agent_wallet(t.TempDir(), "worker-1")
	agent, err := New_selfauthority(wallet, "broker.test", []string{b.ca_file})
	if err != nil {
		t.Fatal(err)
	}
	b.connect(agent)
	return agent
}

// ------------------------------------------------------------------ service IDs

// add_service mirrors the service ID endpoints of Service_Handler on the fake broker.
func (b *test_broker) add_service(domain string, bad_chain bool) {
	base := "/api/rest/v2/service/this/"

	b.mux.HandleFunc("POST "+base+"identity/{verb}", func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b.mu.Lock()
		due := b.update_due
		b.rotations++
		b.mu.Unlock()

		switch r.PathValue("verb") {
		case "revoke":
			w.WriteHeader(http.StatusFound)
			w.Write([]byte(`{"error":"Nothing to revoke"}`))
		case "update":
			if !due {
				w.Write([]byte(`{"error":"no change: ` + domain + ` expires in 80 days (88%)"}`))
				return
			}
			fallthrough
		default:
			b.issue(w, domain)
		}
	})

	b.mux.HandleFunc("GET "+base+"trust-chain", func(w http.ResponseWriter, r *http.Request) {
		if bad_chain {
			w.Write([]byte("not a certificate"))
			return
		}
		w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.ca.Raw}))
	})
}

// service_perimeter returns an enrolled agent and its perimeter, with a service wallet.
func service_perimeter(t *testing.T, b *test_broker) (*Selfauthority, *Perimeter, *Filesystem_Service_ID_Wallet, *event_log) {
	t.Helper()
	agent, log := enrolled(t, b)
	dir := t.TempDir()
	wallet, _ := Service_wallet(dir)
	perimeter, err := New_perimeter(agent, wallet, nil, Cache_Windows{})
	if err != nil {
		t.Fatal(err)
	}
	return agent, perimeter, wallet, log
}

// add_managed mirrors Service_Handler for a named domain: issued if the caller manages it.
func (b *test_broker) add_managed(managed string) {
	b.mux.HandleFunc("POST /api/rest/v2/service/{domain}/identity/{verb}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("domain") != managed {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":"Service must exist and you must have the correct roles: manager/administrator, or manager/administrator of the organization"}`))
			return
		}
		if r.PathValue("verb") == "update" {
			w.Write([]byte(`{"error":"no change: ` + managed + ` expires in 80 days (88%)"}`))
			return
		}
		b.issue(w, managed)
	})
}

// ------------------------------------------------------------------ the perimeter API

// fake_perimeter mirrors Identity_Perimeter_Handler and Intent_Handler: profiles are programmed
// per serial number (or intent value), and every fetch is counted.
type fake_perimeter struct {
	mu       sync.Mutex
	profiles map[string]string // serial or intent -> response body (200)
	fetches  map[string]int
	down     bool          // answer 503, as a load balancer in front of a broker that is down
	gate     chan struct{} // if set, profile fetches wait for it (to observe background refreshes)
	bound    map[string]string
}

func (f *fake_perimeter) set(reference string, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.profiles[reference] = body
}

func (f *fake_perimeter) set_down(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fake_perimeter) fetched(reference string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches[reference]
}

func (b *test_broker) add_perimeter() *fake_perimeter {
	f := &fake_perimeter{profiles: map[string]string{}, fetches: map[string]int{}, bound: map[string]string{}}
	base := "/api/rest/v2/perimeter/"

	b.mux.HandleFunc("GET "+base+"identity/{sn}/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "perimeter.broker.test" || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		f.mu.Lock()
		gate, down := f.gate, f.down
		f.mu.Unlock()
		if gate != nil {
			<-gate
		}

		reference := r.PathValue("sn")
		f.mu.Lock()
		f.fetches[reference]++
		body, known := f.profiles[reference]
		f.mu.Unlock()

		switch {
		case down:
			w.WriteHeader(http.StatusServiceUnavailable)
		case !known:
			w.Write([]byte(`{"outcome":"PB_0006_Unknown_Identity_Plus_anonymous_certificate"}`))
		default:
			w.Write([]byte(body))
		}
	})

	b.mux.HandleFunc("POST "+base+"identity/{sn}/bind/{local_id}", func(w http.ResponseWriter, r *http.Request) {
		sn, local := r.PathValue("sn"), r.PathValue("local_id")
		f.mu.Lock()
		f.bound[local] = sn
		f.mu.Unlock()
		w.Write([]byte(`{"outcome":"OK_0001_Subject_anonymous_certificate_valid","local_user_id":"` + local + `","authorizing_certificate":` + sn + `}`))
	})

	b.mux.HandleFunc("DELETE "+base+"identity/terminate/{local_id}", func(w http.ResponseWriter, r *http.Request) {
		local := r.PathValue("local_id")
		f.mu.Lock()
		_, was := f.bound[local]
		delete(f.bound, local)
		f.mu.Unlock()
		if !was {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"outcome":"ER_0005_Subject_user_name_was_never_associated"}`))
			return
		}
		w.Write([]byte(`{"outcome":"OK_0101_Subject_user_disassociated"}`)) // names no certificate
	})

	b.mux.HandleFunc("POST "+base+"intent", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("type") == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Write([]byte(`{"outcome":"OK_0000_Acknowledged","value":"intent-123","subdomain":"acme"}`))
	})

	return f
}

// test_clock is a clock the test moves by hand.
type test_clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *test_clock) time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *test_clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// validating_perimeter returns an enrolled agent's perimeter, with its store, on a shared clock
// the test moves, and windows of 5 minutes, 2 hours and 48 hours.
func validating_perimeter(t *testing.T, b *test_broker) (*Perimeter, *Mem_Perimeter_KV_Store, *test_clock) {
	t.Helper()
	agent, _ := enrolled(t, b)
	clock := &test_clock{now: time.Now()}
	store := New_mem_perimeter_kv_store()
	store.now = clock.time
	perimeter, err := New_perimeter(agent, nil, store, Cache_Windows{})
	if err != nil {
		t.Fatal(err)
	}
	perimeter.now = clock.time
	return perimeter, store, clock
}

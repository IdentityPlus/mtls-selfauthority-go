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
	"sync"
	"time"
)

// Perimeter_KV_Store is where a Perimeter keeps cached profiles, invalidations, background
// refresh claims and pending intents. The default, Mem_Perimeter_KV_Store, keeps them in the
// process; implement this interface to share them between workers (Redis, for example).
//
// Only these four primitives are the store's job; the Perimeter builds everything on top.
// Values must be dropped once their TTL has passed. All methods must be safe for use by several
// goroutines; Consume and Put_if_absent must be atomic.
//
// One store per service. Identity Plus answers profile requests in the context of the service
// asking: the local account, organization and roles in a profile are those of that service.
// A store shared by several services (one Redis behind a gateway, for example) must therefore
// keep each service's keys apart, by prefixing every key with the service (for example its
// domain): profile keys, and the idp:... keys for invalidations, claims and intents alike.
// Otherwise one service would be served another's roles, and an invalidation in one would
// invalidate the others.
//
// Errors (the store is unreachable, for example) never fail a validation: a failed read is a
// cache miss, a failed write is logged.
type Perimeter_KV_Store interface {
	// Put stores the value under the key, replacing any previous one, for ttl
	// (Redis: SET key value PX ttl).
	Put(ctx context.Context, key string, value string, ttl time.Duration) error

	// Get returns the value under the key; found is false if there is none or it expired.
	Get(ctx context.Context, key string) (value string, found bool, err error)

	// Consume removes the value under the key and returns it, atomically: when two workers
	// consume the same key, only one gets the value (Redis: GETDEL). Used for single-use intents
	// and to release refresh claims.
	Consume(ctx context.Context, key string) (value string, found bool, err error)

	// Put_if_absent stores the value only if the key is absent or expired, atomically: when two
	// workers try at once, only one succeeds (Redis: SET key value NX PX ttl).
	Put_if_absent(ctx context.Context, key string, value string, ttl time.Duration) (stored bool, err error)
}

// Cache_Windows are the times that govern how a Perimeter serves cached profiles. A zero field
// takes the default.
type Cache_Windows struct {
	// Risk_window: how long a cached profile is served without asking Identity Plus again; the
	// longest a revocation can go unnoticed for a non-privileged identity. Default 5 minutes.
	Risk_window time.Duration

	// Async_window: up to this age, a privileged profile is served from the cache while it is
	// refreshed in the background. Default 2 hours.
	Async_window time.Duration

	// Retention: how long privileged and final (revoked, expired, unknown...) profiles are kept,
	// and served during an outage of the broker. Default 48 hours.
	Retention time.Duration
}

// Default_cache_windows are the windows used where none are given.
var Default_cache_windows = Cache_Windows{Risk_window: 5 * time.Minute, Async_window: 2 * time.Hour, Retention: 48 * time.Hour}

// with_defaults fills the zero fields with the defaults.
func (w Cache_Windows) with_defaults() Cache_Windows {
	if w.Risk_window <= 0 {
		w.Risk_window = Default_cache_windows.Risk_window
	}
	if w.Async_window <= 0 {
		w.Async_window = Default_cache_windows.Async_window
	}
	if w.Retention <= 0 {
		w.Retention = Default_cache_windows.Retention
	}
	return w
}

// ------------------------------------------------------------------ in memory

// mem_sweep_every is the number of writes between two full sweeps of expired values.
const mem_sweep_every = 1024

// Mem_Perimeter_KV_Store is the default Perimeter_KV_Store: in the process, so per worker.
// Expired values are dropped when read, and in a full sweep every 1024 writes, so keys that are
// never read again do not accumulate.
type Mem_Perimeter_KV_Store struct {
	mu     sync.Mutex
	values map[string]ephemeral_value
	writes int
	now    func() time.Time // the clock; replaced in tests
}

type ephemeral_value struct {
	value      string
	expires_at time.Time
}

// compile-time check
var _ Perimeter_KV_Store = (*Mem_Perimeter_KV_Store)(nil)

// New_mem_perimeter_kv_store returns an empty in-memory store.
func New_mem_perimeter_kv_store() *Mem_Perimeter_KV_Store {
	return &Mem_Perimeter_KV_Store{values: map[string]ephemeral_value{}, now: time.Now}
}

// Put stores the value for ttl.
func (m *Mem_Perimeter_KV_Store) Put(_ context.Context, key string, value string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	m.values[key] = ephemeral_value{value: value, expires_at: now.Add(ttl)}
	m.sweep(now)
	return nil
}

// Get returns the value, unless absent or expired; an expired value is removed.
func (m *Mem_Perimeter_KV_Store) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, found := m.values[key]
	if !found {
		return "", false, nil
	}
	if !m.now().Before(v.expires_at) {
		delete(m.values, key)
		return "", false, nil
	}
	return v.value, true, nil
}

// Consume removes the value and returns it, unless absent or expired.
func (m *Mem_Perimeter_KV_Store) Consume(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	v, found := m.values[key]
	if !found {
		return "", false, nil
	}
	delete(m.values, key)
	if !m.now().Before(v.expires_at) {
		return "", false, nil
	}
	return v.value, true, nil
}

// Put_if_absent stores the value only if the key is absent or expired.
func (m *Mem_Perimeter_KV_Store) Put_if_absent(_ context.Context, key string, value string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	if v, found := m.values[key]; found && now.Before(v.expires_at) {
		return false, nil
	}
	m.values[key] = ephemeral_value{value: value, expires_at: now.Add(ttl)}
	m.sweep(now)
	return true, nil
}

// Size returns the number of values held, expired ones included until they are swept.
func (m *Mem_Perimeter_KV_Store) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.values)
}

// sweep removes every expired value, once every mem_sweep_every writes. The caller holds mu.
func (m *Mem_Perimeter_KV_Store) sweep(now time.Time) {
	m.writes++
	if m.writes%mem_sweep_every != 0 {
		return
	}
	for key, v := range m.values {
		if !now.Before(v.expires_at) {
			delete(m.values, key) // deleting while ranging is allowed in Go
		}
	}
}

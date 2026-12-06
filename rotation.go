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
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Rotation_Event is what a Rotation_Listener is notified about: which ID was checked, and
// whether a new one was issued.
type Rotation_Event string

const (
	// AGENT: a new agent ID (the one the Selfauthority presents on its own mTLS connections)
	// was saved and taken into use.
	AGENT Rotation_Event = "AGENT"
	// SERVICE: a new service ID was issued through a Perimeter and saved to the service wallet.
	SERVICE Rotation_Event = "SERVICE"
	// AGENT_NOOP: the agent ID was checked and not rotated, usually because no renewal was
	// due; the ID passed says why.
	AGENT_NOOP Rotation_Event = "AGENT_NOOP"
	// SERVICE_NOOP: the service ID was checked and not rotated, usually because no renewal was
	// due; the ID passed says why.
	SERVICE_NOOP Rotation_Event = "SERVICE_NOOP"
)

// Rotation_Listener receives a notification each time an ID is checked for rotation: when a
// new ID has been saved to its wallet (and, for the agent ID, taken into use), and when no new
// ID was issued. Register it with Selfauthority.On_rotation.
//
// Typical use: reload a component that reads the ID from disk on its own, such as a TLS
// terminator or a sidecar serving the service ID.
//
// For a rotation, id is the new ID: it contains secret material, do not log its fields. For a
// no-op, id is the response without an ID: its Error says why nothing was issued, and Issued()
// is false.
//
// Listeners run on the goroutine that performed the rotation, after the rotation lock is
// released, so they may call the agent (even Renew). A listener that panics is logged and does
// not affect the rotation or the other listeners. Listeners must not call Close: Close waits
// for the rotation goroutines, including the one running the listener.
type Rotation_Listener func(event Rotation_Event, id *MTLS_ID)

// rotation_task is a periodic rotation running on its own goroutine, until cancelled.
type rotation_task struct {
	cancel context.CancelFunc
	done   chan struct{} // closed when the goroutine has exited
}

// stopped reports whether the task's goroutine has exited.
func (t *rotation_task) stopped() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

// autorotation is the automatic rotation state of an agent, embedded in Selfauthority.
type autorotation struct {
	mu                  sync.Mutex // guards the fields below
	agent_rotation      *rotation_task
	dependent_rotations []*rotation_task // service rotations, which require the agent's
	running             sync.WaitGroup   // every rotation goroutine, for Close
	listeners           []Rotation_Listener
}

// ------------------------------------------------------------------ public API

// Enable_autorotation calls Update every `every`, on a goroutine of its own, until disabled.
// The first check happens after `every`; call Update once first for an immediate check.
// Failures are logged and retried at the next check. Does nothing if automatic rotation is
// already enabled.
//
// Service ID rotation (Perimeter.Enable_autorotation) can only be enabled while this runs: a
// service ID is issued with the agent ID, and rotating a service (often with load balancers
// and other dependencies to reload) while the agent ID is left to expire makes no sense. If
// agents are rotated outside this library, rotate the service ID the same way.
func (s *Selfauthority) Enable_autorotation(every time.Duration) error {
	if every <= 0 {
		return fmt.Errorf("the rotation interval must be positive, got %v", every)
	}

	s.auto.mu.Lock()
	defer s.auto.mu.Unlock()

	if s.auto.agent_rotation != nil {
		return nil
	}

	s.auto.agent_rotation = s.schedule(every, "agent", func(ctx context.Context) error {
		_, err := s.Update(ctx)
		return err
	})
	return nil
}

// Disable_autorotation stops the automatic rotation of the agent ID, and of any service ID
// rotated by a Perimeter on this agent. A rotation already in progress is cancelled; this
// does not wait for it (Close does).
func (s *Selfauthority) Disable_autorotation() {
	s.auto.mu.Lock()
	defer s.auto.mu.Unlock()

	if s.auto.agent_rotation != nil {
		s.auto.agent_rotation.cancel()
		s.auto.agent_rotation = nil
	}
	for _, task := range s.auto.dependent_rotations {
		task.cancel()
	}
	s.auto.dependent_rotations = nil
}

// Is_autorotating reports whether the agent ID is rotated automatically.
func (s *Selfauthority) Is_autorotating() bool {
	s.auto.mu.Lock()
	defer s.auto.mu.Unlock()
	return s.auto.agent_rotation != nil
}

// On_rotation registers a listener, called after each rotation check of the agent ID and of
// service IDs issued through a Perimeter on this agent.
func (s *Selfauthority) On_rotation(listener Rotation_Listener) {
	if listener == nil {
		return
	}
	s.auto.mu.Lock()
	defer s.auto.mu.Unlock()
	s.auto.listeners = append(s.auto.listeners, listener)
}

// Close stops all automatic rotation, agent and service, and waits for the rotation
// goroutines to exit. The agent remains usable for calls. Must not be called from a
// Rotation_Listener.
func (s *Selfauthority) Close() error {
	s.Disable_autorotation()
	s.auto.running.Wait()
	return nil
}

// ------------------------------------------------------------------ for Perimeter

// schedule_dependent_rotation schedules a service rotation for a Perimeter; it stops when the
// agent's rotation is disabled. Fails if the agent's automatic rotation is not enabled.
func (s *Selfauthority) schedule_dependent_rotation(every time.Duration, name string, rotation func(ctx context.Context) error) (*rotation_task, error) {
	if every <= 0 {
		return nil, fmt.Errorf("the rotation interval must be positive, got %v", every)
	}

	s.auto.mu.Lock()
	defer s.auto.mu.Unlock()

	if s.auto.agent_rotation == nil {
		return nil, errors.New("enable the agent's autorotation first: service IDs are issued with the agent ID")
	}

	task := s.schedule(every, name, rotation)
	s.auto.dependent_rotations = append(s.auto.dependent_rotations, task)
	return task, nil
}

// rotating runs a rotation under the rotation lock, so two rotations (scheduled or manual,
// agent or service) never interleave their save and use.
func (s *Selfauthority) rotating(rotation func()) {
	s.rotation_mu.Lock()
	defer s.rotation_mu.Unlock()
	rotation()
}

// notify calls the listeners; a panicking listener is logged and does not stop the others.
// Called without the rotation lock held.
func (s *Selfauthority) notify(event Rotation_Event, id *MTLS_ID) {
	s.auto.mu.Lock()
	listeners := append([]Rotation_Listener(nil), s.auto.listeners...) // a copy: listeners may register others
	s.auto.mu.Unlock()

	for _, listener := range listeners {
		call_listener(listener, event, id)
	}
}

// ------------------------------------------------------------------ internals

// call_listener calls one listener, turning a panic into a log entry.
func call_listener(listener Rotation_Listener, event Rotation_Event, id *MTLS_ID) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("Rotation listener failed", "event", event, "panic", r)
		}
	}()
	listener(event, id)
}

// schedule starts a goroutine that runs rotation every `every` (fixed delay: the next run is
// scheduled when the previous one ends), until the task is cancelled. The caller holds
// s.auto.mu.
func (s *Selfauthority) schedule(every time.Duration, name string, rotation func(ctx context.Context) error) *rotation_task {
	ctx, cancel := context.WithCancel(context.Background())
	task := &rotation_task{cancel: cancel, done: make(chan struct{})}

	s.auto.running.Add(1)
	go func() {
		defer s.auto.running.Done()
		defer close(task.done)

		timer := time.NewTimer(every)
		defer timer.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if err := rotation(ctx); err != nil && ctx.Err() == nil {
					slog.Warn("Automatic certificate rotation failed", "rotation", name, "retry_in", every, "error", err)
				}
				timer.Reset(every)
			}
		}
	}()

	return task
}

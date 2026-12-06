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
	"sync/atomic"
	"testing"
	"time"
)

func Test_listeners(t *testing.T) {
	b := new_test_broker(t)
	agent, log := enrolled(t, b)
	ctx := context.Background()

	if log.count(AGENT) != 1 {
		t.Fatal("enrollment must notify AGENT")
	}

	// a panicking listener does not stop the others, nor the rotation
	agent.On_rotation(func(Rotation_Event, *MTLS_ID) { panic("listener bug") })

	if _, err := agent.Update(ctx); err != nil { // not due
		t.Fatal(err)
	}
	if log.count(AGENT_NOOP) != 1 {
		t.Fatal("a not-due update must notify AGENT_NOOP")
	}

	if _, err := agent.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	if log.count(AGENT) != 2 {
		t.Fatal("a renewal must notify AGENT")
	}
}

func Test_listener_may_call_the_agent(t *testing.T) {
	b := new_test_broker(t)
	agent, _ := enrolled(t, b)

	// Go mutexes are not reentrant: this would deadlock if listeners ran under the rotation lock
	done := make(chan struct{})
	var first atomic.Bool // not sync.Once: Once.Do blocks a reentrant second call until the first returns
	agent.On_rotation(func(event Rotation_Event, _ *MTLS_ID) {
		if event == AGENT_NOOP && first.CompareAndSwap(false, true) {
			agent.Update(context.Background()) // notifies this listener again, which now does nothing
			close(done)
		}
	})

	go agent.Update(context.Background())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a listener calling the agent deadlocked")
	}
}

func Test_autorotation(t *testing.T) {
	b := new_test_broker(t)
	agent, log := enrolled(t, b)

	if err := agent.Enable_autorotation(0); err == nil {
		t.Fatal("a zero interval must be refused")
	}
	if err := agent.Enable_autorotation(10 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := agent.Enable_autorotation(time.Hour); err != nil { // already enabled: no-op
		t.Fatal(err)
	}
	if !agent.Is_autorotating() {
		t.Fatal("autorotation must be on")
	}

	eventually(t, "checks that find nothing due", func() bool { return log.count(AGENT_NOOP) >= 2 })

	before, _ := agent.Mtls_id().Serial_number()
	b.set_due(true)
	eventually(t, "a rotation when due", func() bool { return log.count(AGENT) >= 2 })
	b.set_due(false)

	after, _ := agent.Mtls_id().Serial_number()
	if before.Cmp(after) == 0 {
		t.Fatal("autorotation must take the new ID into use")
	}

	// after Close, nothing runs any more
	agent.Close()
	if agent.Is_autorotating() {
		t.Fatal("autorotation must be off after Close")
	}
	calls := b.rotation_calls()
	time.Sleep(50 * time.Millisecond)
	if b.rotation_calls() != calls {
		t.Fatal("no rotation may run after Close")
	}
}

func Test_dependent_rotation(t *testing.T) {
	b := new_test_broker(t)
	agent, _ := enrolled(t, b)

	noop := func(context.Context) error { return nil }

	if _, err := agent.schedule_dependent_rotation(time.Hour, "service", noop); err == nil {
		t.Fatal("a service rotation requires the agent's autorotation")
	}

	agent.Enable_autorotation(time.Hour)
	task, err := agent.schedule_dependent_rotation(time.Hour, "service", noop)
	if err != nil {
		t.Fatal(err)
	}

	agent.Disable_autorotation() // cascades to the service rotation
	eventually(t, "the service rotation to stop", task.stopped)
}

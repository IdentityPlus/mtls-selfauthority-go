/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
)

// hook_timeout bounds a rotation command, so a stuck reload cannot stop the rotations.
const hook_timeout = 5 * time.Minute

// daemon keeps the agent ID (and, with -service, the service ID) rotated until it receives
// SIGTERM or SIGINT. It replaces the cron scripts: after each rotation, it runs the configured
// command, typically a reload of the component that reads the ID from disk.
func (app *cli) daemon(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("daemon", flag.ContinueOnError)
	every := flags.Duration("every", time.Hour, "time between rotation checks")
	service := flags.Bool("service", false, "also rotate the service ID")
	on_agent := flags.String("on-agent-rotation", "", "command to run after the agent ID is rotated")
	on_service := flags.String("on-service-rotation", "", "command to run after the service ID is rotated")
	if err := flags.Parse(args); err != nil {
		return exit_usage
	}
	if *every <= 0 {
		return usage("selfauthority daemon -every must be positive, for example 1h or 30m")
	}

	agent, perimeter := app.agent, app.perimeter
	if !agent.Has_id() {
		return failed(errors.New("no agent ID in " + app.config.Id_directory + ": enroll first"))
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	// after each rotation: log it and run the command
	agent.On_rotation(func(event selfauthority.Rotation_Event, id *selfauthority.MTLS_ID) {
		switch event {
		case selfauthority.AGENT_NOOP, selfauthority.SERVICE_NOOP:
			slog.Info("Rotation check: not due", "event", event, "reason", id.Error)
		case selfauthority.AGENT:
			slog.Info("Agent ID rotated", "name", id.Name)
			app.run_hook(ctx, *on_agent, event, id)
		case selfauthority.SERVICE:
			slog.Info("Service ID rotated", "name", id.Name)
			app.run_hook(ctx, *on_service, event, id)
		}
	})

	// a first check now, instead of after a full interval
	if _, err := agent.Update(ctx); err != nil {
		slog.Warn("Agent ID check failed; retrying on schedule", "error", err)
	}
	if *service {
		if _, err := perimeter.Get_trust_chain(ctx); err != nil {
			slog.Warn("Trust chain refresh failed", "error", err)
		}
		if _, err := perimeter.Update_service_identity(ctx); err != nil {
			slog.Warn("Service ID check failed; retrying on schedule", "error", err)
		}
	}

	if err := agent.Enable_autorotation(*every); err != nil {
		return failed(err)
	}
	if *service {
		if err := perimeter.Enable_autorotation(*every); err != nil {
			return failed(err)
		}
	}

	slog.Info("selfauthority daemon running", "agent", app.config.Device_name, "service", *service, "every", every.String(), "identity_directory", app.config.Id_directory)

	<-ctx.Done()
	slog.Info("Stopping")
	agent.Close()
	return exit_ok
}

// run_hook runs a rotation command with the shell, with the rotation's details in the
// environment, and logs its output. A failure is logged; the rotation itself has succeeded.
func (app *cli) run_hook(ctx context.Context, command string, event selfauthority.Rotation_Event, id *selfauthority.MTLS_ID) {
	if strings.TrimSpace(command) == "" {
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hook_timeout) // finish a reload even while stopping
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/C", command)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", command)
	}

	serial := ""
	if s, err := id.Serial_number(); err == nil {
		serial = fmt.Sprintf("%X", s)
	}
	cmd.Env = append(os.Environ(),
		"SELFAUTHORITY_EVENT="+string(event),
		"SELFAUTHORITY_NAME="+id.Name,
		"SELFAUTHORITY_SERIAL="+serial,
		"SELFAUTHORITY_ID_DIRECTORY="+app.config.Id_directory,
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		slog.Warn("Rotation command failed", "event", event, "command", command, "error", err, "output", strings.TrimSpace(string(output)))
		return
	}
	slog.Info("Rotation command done", "event", event, "command", command, "output", strings.TrimSpace(string(output)))
}

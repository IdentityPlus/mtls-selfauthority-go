/*
 * Copyright (c) 2026 Identity Plus, Inc.
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * Part of the Identity Plus selfauthority client library for Go. Use of this source code is
 * governed by the Clear BSD License, found in the LICENSE file at the root of this repository.
 * The license grants no patent rights.
 */

// Command selfauthority is the Identity Plus command line interface: enroll this machine as an
// agent (with a token or interactively), renew its ID, manage the service ID and the trust
// chain, manage the other agents, and run as a daemon that keeps the IDs rotated.
//
// Configuration comes from defaults, then mtls-id.yaml (in the working directory, or -c), then
// the flags. See help.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
	"github.com/IdentityPlus/mtls-selfauthority-go/v3/internal/interactive"
)

// exit codes
const (
	exit_ok    = 0
	exit_error = 1
	exit_usage = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

// cli is one run: the configuration and, created when needed, the agent and its perimeter.
type cli struct {
	config    *config
	terminal  *interactive.Terminal
	agent     *selfauthority.Selfauthority
	perimeter *selfauthority.Perimeter
	noop      string // why the last rotation check did not rotate
	last_err  error  // the last error printed, for hints
}

func run(args []string) int {
	flags := flag.NewFlagSet("selfauthority", flag.ContinueOnError)
	flags.Usage = print_help

	config_path := flags.String("c", "", "configuration file")
	verbose := flags.Bool("v", false, "verbose")
	id_directory := flags.String("f", "", "identity directory")
	device_name := flags.String("d", "", "agent (device) name")
	broker := flags.String("s", "", "identity broker")
	dark := flags.Bool("dark", false, "draw QR codes for a dark terminal")
	var trust []string
	flags.Func("t", "additional trusted CA (PEM file); repeatable", func(v string) error {
		trust = append(trust, v)
		return nil
	})

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exit_ok
		}
		return exit_usage
	}

	c, err := load_config(*config_path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exit_error
	}
	if *verbose {
		c.Verbose = true
	}
	if *id_directory != "" {
		c.Id_directory = *id_directory
	}
	if *device_name != "" {
		c.Device_name = *device_name
	}
	if *broker != "" {
		c.Broker = *broker
	}
	c.Trust_store = append(c.Trust_store, trust...)

	if c.Verbose {
		slog.SetLogLoggerLevel(slog.LevelDebug) // every call to Identity Plus: method and URL only
	}

	rest := flags.Args()
	if len(rest) == 0 {
		print_help()
		return exit_usage
	}

	app := &cli{config: c, terminal: &interactive.Terminal{In: bufio.NewReader(os.Stdin), Out: os.Stdout, Dark: *dark}}
	if c.Verbose {
		app.print_config(rest[0])
	}

	return app.dispatch(context.Background(), rest[0], rest[1:])
}

// dispatch runs a command; the old command names are kept as synonyms.
func (app *cli) dispatch(ctx context.Context, command string, args []string) int {
	switch command {
	case "help":
		print_help()
		return exit_ok
	case "version":
		fmt.Printf("selfauthority %s (Identity Plus REST API %s), Copyright (c) Identity Plus, Inc. -> https://identity.plus\n", selfauthority.Version, selfauthority.Api_version)
		return exit_ok
	}

	if err := app.open(); err != nil {
		return failed(err)
	}
	agent := app.agent

	switch command {

	// ---- enrollment
	case "enroll":
		if len(args) == 0 {
			return app.enroll_interactively(ctx, "")
		}
		return app.enroll(ctx, args[0])

	case "start":
		email := ""
		if len(args) > 0 {
			email = args[0]
		}
		return app.enroll_interactively(ctx, email)

	case "verify-email":
		if len(args) < 2 {
			return usage("selfauthority [flags] verify-email session-id code")
		}
		session, err := agent.Verify_email(ctx, args[0], args[1])
		if err != nil {
			return failed(err)
		}
		token, err := interactive.Continue(ctx, agent, session, "", app.terminal)
		if err != nil {
			return failed(err)
		}
		return app.enroll(ctx, token)

	case "assist", "assist-enroll":
		if len(args) < 1 {
			return usage("selfauthority [flags] assist service-domain")
		}
		return print_result(agent.Assist_enroll(ctx, args[0]))

	// ---- agent ID
	case "renew":
		return app.rotation("agent ID", func() (*selfauthority.MTLS_ID, error) { return agent.Renew(ctx) }, agent_location(app))

	case "update":
		return app.rotation("agent ID", func() (*selfauthority.MTLS_ID, error) { return agent.Update(ctx) }, agent_location(app))

	// ---- service ID
	case "service-identity":
		if len(args) < 1 {
			return usage("selfauthority [flags] service-identity issue|renew|update|revoke [service-domain]")
		}
		switch args[0] {
		case "issue", "renew", "update":
			return app.service_identity(ctx, args[0], args[1:])
		case "revoke":
			domain := ""
			if len(args) > 1 {
				domain = args[1]
			}
			return print_result(app.perimeter.Revoke_service_identity(ctx, domain))
		default:
			return usage("selfauthority [flags] service-identity issue|renew|update|revoke [service-domain]")
		}

	case "issue-service-identity":
		return app.service_identity(ctx, "issue", args)
	case "renew-service-identity":
		return app.service_identity(ctx, "renew", args)
	case "update-service", "update-service-identity":
		return app.service_identity(ctx, "update", args)

	case "get-trust-chain":
		if len(args) > 0 && args[0] != "this" { // a managed service: its own service-id folder
			wallet, err := selfauthority.Managed_service_wallet(app.config.Id_directory, args[0])
			if err != nil {
				return failed(err)
			}
			return print_result(app.agent.Save_trust_chain(ctx, wallet))
		}
		return print_result(app.perimeter.Get_trust_chain(ctx))

	// ---- other agents
	case "list-agents", "list-devices":
		return print_result(agent.Agents(ctx))
	case "revoke", "lock", "clear":
		if len(args) < 1 {
			return usage("selfauthority [flags] " + command + " agent-name")
		}
		calls := map[string]func(context.Context, string) (string, error){"revoke": agent.Revoke, "lock": agent.Lock, "clear": agent.Clear}
		return print_result(calls[command](ctx, args[0]))

	// ---- information and raw calls
	case "connection-type":
		return print_result(agent.Connection_type(ctx))
	case "ui-details":
		if len(args) < 1 {
			return usage("selfauthority [flags] ui-details service-domain")
		}
		return print_result(agent.Service_ui_details(ctx, args[0]))
	case "get":
		if len(args) < 1 {
			return usage("selfauthority [flags] get url")
		}
		return app.call(ctx, "GET", args[0], "")
	case "post":
		if len(args) < 2 {
			return usage("selfauthority [flags] post url body")
		}
		return app.call(ctx, "POST", args[0], args[1])

	// ---- daemon
	case "daemon":
		return app.daemon(ctx, args)

	default:
		fmt.Fprintln(os.Stderr, "unknown command:", command)
		print_help()
		return exit_usage
	}
}

// open creates the agent (with the ID found in the wallet, if any) and its perimeter.
func (app *cli) open() error {
	wallet, err := selfauthority.Agent_wallet(app.config.Id_directory, app.config.Device_name)
	if err != nil {
		return err
	}
	if app.agent, err = selfauthority.New_selfauthority(wallet, app.config.Broker, app.config.existing_trust_store()); err != nil {
		return err
	}

	service_wallet, err := selfauthority.Service_wallet(app.config.Id_directory)
	if err != nil {
		return err
	}
	if app.perimeter, err = selfauthority.New_perimeter(app.agent, service_wallet, nil, selfauthority.Cache_Windows{}); err != nil {
		return err
	}

	// the reason a rotation check did not rotate, for printing
	app.agent.On_rotation(func(event selfauthority.Rotation_Event, id *selfauthority.MTLS_ID) {
		if event == selfauthority.AGENT_NOOP || event == selfauthority.SERVICE_NOOP {
			app.noop = id.Error
		}
	})
	return nil
}

// ------------------------------------------------------------------ commands

func (app *cli) enroll(ctx context.Context, token string) int {
	if app.agent.Has_id() {
		fmt.Fprintf(os.Stderr, "note: %q already has an ID in %s; it will be replaced\n", app.config.Device_name, app.config.Id_directory)
	}
	fmt.Println("enrolling", app.config.Device_name, "...")
	id, err := app.agent.Enroll(ctx, strings.TrimSpace(token))
	if err != nil {
		return failed(err)
	}
	print_id("enrolled", id, agent_location(app))
	return exit_ok
}

func (app *cli) enroll_interactively(ctx context.Context, email string) int {
	token, err := interactive.Token(ctx, app.agent, email, app.terminal)
	if err != nil {
		return failed(err)
	}
	return app.enroll(ctx, token)
}

// rotation runs a renewal or update and prints the outcome.
func (app *cli) rotation(what string, rotate func() (*selfauthority.MTLS_ID, error), location string) int {
	id, err := rotate()
	if err != nil {
		app.last_err = err
		return failed(err)
	}
	if id == nil {
		fmt.Printf("%s not renewed: %s\n", what, app.noop)
		return exit_ok
	}
	print_id("renewed", id, location)
	return exit_ok
}

// service_identity issues, renews or updates a service ID: the agent's own service (no domain,
// or "this"), kept in service-id/, or a service it manages, kept in services/<domain>/.
func (app *cli) service_identity(ctx context.Context, verb string, args []string) int {
	domain := ""
	if len(args) > 0 {
		domain = strings.TrimSpace(args[0])
	}

	var rotate func() (*selfauthority.MTLS_ID, error)
	location := filepath.Join(app.config.Id_directory, "service-id")

	if domain == "" || domain == "this" {
		p := app.perimeter
		operations := map[string]func(context.Context) (*selfauthority.MTLS_ID, error){
			"issue": p.Issue_service_identity, "renew": p.Renew_service_identity, "update": p.Update_service_identity,
		}
		rotate = func() (*selfauthority.MTLS_ID, error) { return operations[verb](ctx) }
	} else {
		wallet, err := selfauthority.Managed_service_wallet(app.config.Id_directory, domain)
		if err != nil {
			return failed(err)
		}
		location = wallet.Folder()
		rotate = func() (*selfauthority.MTLS_ID, error) {
			return app.agent.Managed_service_identity(ctx, domain, verb, wallet)
		}
	}

	code := app.rotation("service ID", rotate, location)

	if code == exit_ok && domain != "" && domain != "this" {
		app.after_managed_issue(ctx, domain)
	}
	if code != exit_ok && domain == "" && app.last_error_mentions("Expecting Service Agent") {
		fmt.Fprintln(os.Stderr, "hint: this agent does not belong to a service; name the service it manages:")
		fmt.Fprintln(os.Stderr, "      selfauthority service-identity "+verb+" <service-domain>")
	}
	return code
}

// after_managed_issue makes sure the trust chain nginx needs is next to a managed service ID,
// and shows how to hand the rotation over to the service's own agent.
func (app *cli) after_managed_issue(ctx context.Context, domain string) {
	wallet, err := selfauthority.Managed_service_wallet(app.config.Id_directory, domain)
	if err != nil {
		return
	}

	if _, err := os.Stat(wallet.Trust_chain_path()); err != nil {
		if _, err := app.agent.Save_trust_chain(ctx, wallet); err != nil {
			fmt.Fprintln(os.Stderr, "warning: the trust chain could not be saved:", err)
		} else {
			fmt.Println("trust chain saved in:", wallet.Trust_chain_path())
		}
	}

	service_directory := filepath.Join(app.config.Id_directory, domain)
	fmt.Println()
	fmt.Println("To let the service rotate its own ID from now on, enroll a service agent in its identity directory:")
	fmt.Printf("  selfauthority -s %s assist %s\n", app.broker(), domain)
	fmt.Printf("  selfauthority -s %s -f %s -d <agent-name> enroll <token>\n", app.broker(), service_directory)
	fmt.Printf("  selfauthority -s %s -f %s -d <agent-name> daemon -service -on-service-rotation \"<reload command>\"\n", app.broker(), service_directory)
}

// broker returns the identity broker in use.
func (app *cli) broker() string {
	if app.config.Broker != "" {
		return app.config.Broker
	}
	return selfauthority.Default_broker
}

// last_error_mentions reports whether the last error's message contains text.
func (app *cli) last_error_mentions(text string) bool {
	return app.last_err != nil && strings.Contains(app.last_err.Error(), text)
}

// call makes a raw call with the agent ID and prints the body; a non-2xx status fails.
func (app *cli) call(ctx context.Context, method string, url string, body string) int {
	response, err := app.agent.Mtls_http_call(ctx, method, url, []byte(body), nil)
	if err != nil {
		return failed(err)
	}
	fmt.Println(string(response.Body))
	if !response.Is_success() {
		fmt.Fprintln(os.Stderr, "HTTP status", response.Status)
		return exit_error
	}
	return exit_ok
}

// ------------------------------------------------------------------ output

func agent_location(app *cli) string {
	return app.config.Id_directory
}

// print_id prints what was issued, without any secret.
func print_id(what string, id *selfauthority.MTLS_ID, location string) {
	fmt.Println(what)
	fmt.Println("  name:     ", id.Name)
	if serial, err := id.Serial_number(); err == nil {
		fmt.Printf("  serial:    %X\n", serial)
	}
	if expires, err := id.Not_after(); err == nil {
		fmt.Println("  expires:  ", expires.Local().Format(time.RFC1123))
	}
	fmt.Println("  saved in: ", location)
}

func print_result(result string, err error) int {
	if err != nil {
		return failed(err)
	}
	fmt.Println(result)
	return exit_ok
}

// failed prints an error, with the server's explanation when there is one.
func failed(err error) int {
	fmt.Fprintln(os.Stderr, "error:", err)
	var se *selfauthority.Selfauthority_Error
	if errors.As(err, &se) && se.Body() != "" {
		fmt.Fprintln(os.Stderr, "server said:", se.Body())
	}
	return exit_error
}

func usage(text string) int {
	fmt.Fprintln(os.Stderr, "usage:", text)
	return exit_usage
}

func (app *cli) print_config(command string) {
	c := app.config
	source := c.Source
	if source == "" {
		source = "none (defaults)"
	}
	broker := c.Broker
	if broker == "" {
		broker = selfauthority.Default_broker
	}
	fmt.Fprintln(os.Stderr, "configuration:      ", source)
	fmt.Fprintln(os.Stderr, "identity directory: ", c.Id_directory)
	fmt.Fprintf(os.Stderr, "agent name:          %q\n", c.Device_name)
	fmt.Fprintln(os.Stderr, "identity broker:    ", broker)
	fmt.Fprintln(os.Stderr, "trusted CAs:         system default")
	for _, f := range c.Trust_store {
		fmt.Fprintln(os.Stderr, "trusted CA:         ", f)
	}
	fmt.Fprintln(os.Stderr, "command:            ", command)
	fmt.Fprintln(os.Stderr)
}

func print_help() {
	fmt.Print(`
Identity Plus command line interface, version ` + selfauthority.Version + ` (REST API ` + selfauthority.Api_version + `)
Copyright: Identity Plus, Inc. (https://identity.plus), BSD-3-Clause-Clear license

usage: selfauthority [flags] command [arguments]

flags (they override mtls-id.yaml):
  -c file          configuration file [./mtls-id.yaml, if present]
  -f directory     identity directory, where the IDs are kept [working directory]
  -d name          agent (device) name [host name]
  -s broker        identity broker [identity.plus]
  -t file          additional trusted CA for the broker's servers, PEM; repeatable [system trust store]
  -v               verbose: configuration, and every call to Identity Plus (method and URL only)
  -dark            draw QR codes for a dark terminal background
  -h               this message

mtls-id.yaml (all keys optional; relative paths are relative to the file):
  verbose: false
  id_directory: "."
  device_name: "my-agent"
  identity_broker: "identity.plus"
  trust_store:
    - "./service-id/identity-plus-root-ca.cer"

enrollment:
  enroll [token]               enroll this agent with an autoprovisioning token; without one, interactively
  start [email]                enroll interactively: scan the QR code, or verify the email address
  verify-email session code    complete an email verification and enroll
  assist service-domain        create an autoprovisioning token for a service this agent manages
                               (synonym: assist-enroll)

agent ID:
  renew                        renew the agent ID now
  update                       renew the agent ID if Identity Plus considers it due

service ID:
  service-identity issue|renew|update [domain]
                               issue or renew a service ID (update: only if due)
                               without a domain: the agent's own service (a service agent),
                                 kept in <identity directory>/service-id
                               with a domain: a service the agent's identity manages, kept in
                                 <identity directory>/<domain>/service-id, the service's own
                                 identity directory (the gateway's layout), with the trust chain;
                                 enroll a service agent there to rotate it from then on
  service-identity revoke [domain]        revoke the service ID of this or a managed service
  issue-service-identity, renew-service-identity, update-service-identity [domain]
                               synonyms (update-service is also accepted)
  get-trust-chain [domain]     download and save the authorities that issue client IDs, in the
                               service-id folder of the agent's own service, or of a managed one

other agents:
  list-agents                  list the agents of this selfauthority (synonym: list-devices)
  revoke | lock | clear name   revoke, lock or clear another agent

information and raw calls:
  connection-type              how Identity Plus sees this connection
  ui-details service-domain    what Identity Plus shows about a service
  get url                      GET with the agent ID as client certificate
  post url body                POST with the agent ID as client certificate

daemon:
  daemon [options]             keep the IDs rotated until stopped (SIGTERM or Ctrl+C)
    -every duration            time between rotation checks [1h]; Identity Plus decides when a renewal is due
    -service                   also rotate the service ID, and refresh the trust chain at start
    -on-agent-rotation cmd     run cmd (with sh -c) after the agent ID is rotated
    -on-service-rotation cmd   run cmd (with sh -c) after the service ID is rotated
                               commands get SELFAUTHORITY_EVENT, _NAME, _SERIAL, _ID_DIRECTORY

  version, help

`)
}

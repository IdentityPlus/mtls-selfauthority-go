# mtls-selfauthority-go

The Go library and command line interface for [identity +](https://identity.plus). **Version 3**, connecting to the identity + **REST API v2**.

- **Selfauthority (the agent):** gives a Go workload an identity of its own: enrollment (with a token, or interactively), renewal, automatic rotation, and mTLS connections that present the current ID, before and after rotations.
- **Perimeter (the service side):** finds out who a service's clients are: identity profiles with caching, background refresh and outage fallback; intents; binding local accounts; the service ID and the trust chain.
- **`selfauthority` (the CLI):** the same, from a terminal or a script, plus a daemon that keeps IDs rotated.

It is the Go counterpart of the Java library (libj), with the same design and nomenclature:

- *identity*: the permanent thing; *ID*: the ephemeral document (certificate) pointing to it
- *Selfauthority*: the agent, which holds an ID and acts with it
- *Perimeter*: the service side, which validates clients

No dependencies outside Go's standard library. Go 1.22 or later. [BSD-3-Clause-Clear](LICENSE) license.

## Versions

| Go client | Repository | REST API | License |
|---|---|---|---|
| **3** (this one) | [mtls-selfauthority-go](https://github.com/IdentityPlus/mtls-selfauthority-go) | **v2** | BSD-3-Clause-Clear |
| 1, 2 (retired) | [mtls-self-authority](https://github.com/IdentityPlus/mtls-self-authority) | v1 | AGPL-3.0 |

Version 3 is a rewrite, not an upgrade of the old code: it replaces mtls-self-authority and the identity + code inside mtls-gateway. The old CLI commands and `mtls-id.yaml` files still work.

In code, `selfauthority.Version` is the library version and `selfauthority.Api_version` the REST API version it connects to; `selfauthority version` prints both. The Go module path carries the major version, as Go requires from v2 on: `github.com/IdentityPlus/mtls-selfauthority-go/v3`. Until the API is final, releases are tagged as pre-releases (`v3.0.0-beta.1`, `v3.0.0-beta.2`, ...) and may still change; `v3.0.0` marks the stable API, after which v3 stays backward compatible.

## Repository map

Go infers structure from names and folders rather than declarations. The few rules this repository relies on:

| What you see | What it means |
|---|---|
| `*.go` at the root | the library: one package, `selfauthority` |
| `*_test.go` | tests. Never compiled into a program that imports the library. `fake_broker_test.go` is the shared test infrastructure (a fake identity + broker); the others hold only tests |
| `cmd/selfauthority/` | the CLI (`package main`, a program, not importable) |
| `internal/` | code shared by this repository's programs only: Go refuses to let other modules import it. `internal/interactive` drives the interactive enrollment in a terminal; `internal/journey` runs the library against a live broker |
| `Capitalized_names` | exported (public). `lowercase_names` are private to the package. There are no `public`/`private` keywords: the first letter decides |

Library files: `agent.go` (Selfauthority), `rotation.go` (automatic rotation, listeners), `session.go` (interactive enrollment), `perimeter.go` (Perimeter, service ID, trust chain), `perimeter_profiles.go` (validation, bind, intents), `perimeter_store.go` (cache store, cache windows), `profile.go` (profiles, outcomes), `wallet.go` and `wallet_filesystem.go` (where IDs are kept), `mtls_id.go`, `errors.go`, `http.go`.

## Using the library

```
go get github.com/IdentityPlus/mtls-selfauthority-go/v3@latest
```

```go
import selfauthority "github.com/IdentityPlus/mtls-selfauthority-go/v3"
```

### An agent

```go
wallet, err := selfauthority.Agent_wallet("/var/lib/my-service/identity", "worker-1")
if err != nil {
	return err
}

// Loads the ID from the wallet; enrolls with the token only if the wallet is empty.
agent, err := selfauthority.Provision(ctx, wallet, "", nil, func() (string, error) {
	return os.Getenv("IDP_AUTOPROVISIONING_TOKEN"), nil
})
if err != nil {
	return err
}
defer agent.Close()

// Rotation: identity + decides when a renewal is due; checking hourly is cheap.
agent.Enable_autorotation(time.Hour)

// Any HTTP call with the agent ID as client certificate. The client follows rotations.
client := agent.Mtls_http_client()
response, err := client.Get("https://api.example.com/resource")

// Other mTLS clients (gRPC, database drivers): a tls.Config that follows rotations.
tls_config := agent.Mtls_tls_config()
```

Each agent has its own name, unique within its service (`worker-1`, `worker-2`, ...). Agents sharing a name replace each other's IDs.

A new ID is always saved to the wallet before it is used: identity + revokes the previous certificate once the new one is used, so an ID lost after that point cannot be recovered. The library never revokes its own agent ID; cleaning up agents is the orchestrator's job.

### Rotation listeners

Components that read an ID from disk on their own (nginx, a sidecar) must reload after a rotation:

```go
agent.On_rotation(func(event selfauthority.Rotation_Event, id *selfauthority.MTLS_ID) {
	switch event {
	case selfauthority.SERVICE:
		reload_nginx()
	case selfauthority.AGENT_NOOP, selfauthority.SERVICE_NOOP:
		// checked, nothing due: id.Error says why
	}
})
```

Listeners are called for every rotation check, scheduled or manual, after the rotation lock is released: they may call the agent. They must not call `Close`. A listener that panics is logged and does not affect the rotation or the other listeners. Several services rotating at once each notify; if each triggers a reload, coalesce them.

### A service: validating clients

One Perimeter per service, on that service's own agent: identity + answers in the context of the service asking, so a client's local account and roles are per service.

```go
service_wallet, _ := selfauthority.Service_wallet("/var/lib/my-service/identity")
perimeter, err := selfauthority.New_perimeter(agent, service_wallet, nil, selfauthority.Cache_Windows{})

http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}

	profile, err := perimeter.Identity_profile_of(r.Context(), r.TLS.PeerCertificates[0])
	if err != nil { // fail closed
		http.Error(w, "unable to validate the client", http.StatusServiceUnavailable)
		return
	}
	if !profile.Outcome.Is_ok() { // PB_: revoked, expired, unknown...; ER_: the call failed
		http.Error(w, string(profile.Outcome), http.StatusForbidden)
		return
	}

	fmt.Fprintf(w, "hello %s, roles %v", profile.Local_user_id, profile.Service_roles)
})
```

`Identity_profile` serves from the cache when it can:

| State | When | Served |
|---|---|---|
| hot | younger than the risk window (5 min), or a final outcome (revoked, expired, unknown...), and not invalidated | from the cache |
| warm | privileged (a local account, organization or role) and younger than the async window (2 h) | from the cache, refreshed in the background, once across workers |
| otherwise | | fetched from identity + |
| outage | no response or a 5xx from the broker | a privileged, non-invalidated profile is served until retention (48 h); otherwise an error |

Any other failure is an error: refuse the client. `ER_` outcomes are returned as profiles, never cached. `Invalidate(ctx, serial)` and `Invalidate_all(ctx)` force the next validation to ask identity + again, on every worker sharing the store.

The windows are configurable: `selfauthority.Cache_Windows{Risk_window: time.Minute}`; zero fields take the defaults.

Also on the Perimeter: `Bind` and `Unbind` (local accounts), `Create_intent` and `Consume_intent` (for setups where the service cannot see the client certificate itself; see their documentation for the session requirements), `Get_trust_chain`, and the service ID (`Issue_service_identity`, `Update_service_identity`, `Renew_service_identity`, `Revoke_service_identity`, `Enable_autorotation`, which requires the agent's).

### Errors

Calls to identity + return errors that are, or wrap, `*selfauthority.Selfauthority_Error`:

```go
var se *selfauthority.Selfauthority_Error
if errors.As(err, &se) {
	fmt.Println(se.Status(), se.Body()) // HTTP status (0: no response), and the server's explanation when safe to keep
}
if selfauthority.Is_outage(err) { // no response, or a 5xx
	...
}
```

Local failures (the wallet, the trust store) are plain errors. A cancelled `context` is never an outage. Secrets (keys, passwords, `user_secret`) never appear in errors or logs: `MTLS_ID` and `Identity_Profile` redact them when printed or logged.

### Where IDs and cached profiles are kept

Both are interfaces, with defaults you can replace:

| Interface | Default | Replace it to keep... |
|---|---|---|
| `MTLS_ID_Wallet`, `MTLS_Service_ID_Wallet` | `Filesystem_ID_Wallet`, `Filesystem_Service_ID_Wallet`: files, in the CLI layout, written atomically, keys readable by the owner only | IDs in a secret store, an encrypted file, memory |
| `Perimeter_KV_Store` | `Mem_Perimeter_KV_Store`: in the process, one per Perimeter | cached profiles shared by several workers (Redis) |

The filesystem layout of an identity directory, shared with the CLI and the gateway:

```
<identity directory>/            -f in the CLI; one per service
    <agent>.p12 .password .cer .key
    service-id/
        <domain>.p12 .password .cer .key
        identity-plus-root-ca.cer          the trust chain
```

`Managed_service_wallet(dir, domain)` is `Service_wallet(dir/<domain>)`: the service ID of a service the agent manages, in that service's own identity directory, where the service's own agent finds it later.

A store implements four primitives; the Perimeter builds everything else on top. A Redis store, with [go-redis](https://github.com/redis/go-redis):

```go
type Redis_Store struct {
	client *redis.Client
	prefix string // one per service, for example "api.example.com/"
}

func (s *Redis_Store) Put(ctx context.Context, key, value string, ttl time.Duration) error {
	return s.client.Set(ctx, s.prefix+key, value, ttl).Err()
}

func (s *Redis_Store) Get(ctx context.Context, key string) (string, bool, error) {
	value, err := s.client.Get(ctx, s.prefix+key).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	return value, err == nil, err
}

func (s *Redis_Store) Consume(ctx context.Context, key string) (string, bool, error) {
	value, err := s.client.GetDel(ctx, s.prefix+key).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	return value, err == nil, err
}

func (s *Redis_Store) Put_if_absent(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	return s.client.SetNX(ctx, s.prefix+key, value, ttl).Result()
}
```

**Prefix every key with the service** when one store serves several services, as in a gateway. Cached profiles carry the roles of the service that asked: without the prefix, one service would be served another's roles, and an invalidation in one would invalidate the others.

Cached profiles contain `user_secret`. A store that must not hold it in clear should encrypt values in `Put` and decrypt them in `Get`.

If the store fails, validation still works: a failed read is a cache miss (the broker is asked), a failed write is logged.

## The command line interface

```
sh build.sh                        # static binary in bin/<architecture>/<os>/, for example bin/x86_64/linux/; GOOS=... GOARCH=... to cross-compile
```

`sh build-all.sh` builds every supported platform (Linux, Windows and macOS, on x86_64 and ARM) into `bin/`, with `bin/SHA256SUMS`; check a downloaded binary with `cd bin && sha256sum -c SHA256SUMS --ignore-missing`. The binaries are pure Go: each runs on any distribution and version of its operating system, with nothing to install.

Or: `go install github.com/IdentityPlus/mtls-selfauthority-go/v3/cmd/selfauthority@latest`.

```
selfauthority -s identity.plus -d worker-1 enroll <token>        # or without a token: interactively
selfauthority start you@example.com                              # interactive enrollment, by email
selfauthority update                                             # renew the agent ID if due
selfauthority service-identity update                            # the service ID of this agent's service
selfauthority -f <dir> service-identity issue a.example.com      # the service ID of a service you manage
selfauthority get-trust-chain
selfauthority -v list-agents
selfauthority help                                               # everything else
```

Configuration comes from the defaults, then `mtls-id.yaml` (in the working directory, or `-c file`), then the flags. The file is never written by the CLI; the keys are the same as the earlier CLI's:

```yaml
verbose: false
id_directory: "."                 # relative paths are relative to this file
device_name: "worker-1"           # the agent name
identity_broker: "identity.plus"
trust_store:                      # extra CAs for the broker's servers; missing files are skipped
  - "./service-id/identity-plus-root-ca.cer"
```

Results go to standard output, errors to standard error (with the server's explanation, when there is one). Exit codes: 0 success, 1 error, 2 usage.

### The daemon

`selfauthority daemon` keeps IDs rotated and runs a command after each rotation; it replaces cron jobs and reload scripts:

```
selfauthority -f /var/lib/gw/identity/api.example.com -d gateway daemon \
    -every 1h -service \
    -on-service-rotation "nginx -s reload"
```

It checks at start, then every `-every`. With `-service`, it also rotates the service ID and refreshes the trust chain at start. Commands run with `sh -c`, with `SELFAUTHORITY_EVENT`, `SELFAUTHORITY_NAME`, `SELFAUTHORITY_SERIAL` and `SELFAUTHORITY_ID_DIRECTORY` in their environment, and a 5 minute limit; a failing command is logged and never stops the rotations. It stops on SIGTERM or Ctrl+C.

A systemd unit:

```ini
[Unit]
Description=identity + ID rotation for api.example.com
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/selfauthority -f /var/lib/gw/identity/api.example.com -d gateway daemon -every 1h -service -on-service-rotation "nginx -s reload"
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
```

## Testing

```
go test ./...            # add -race to check for data races
```

The tests run against a fake identity + broker in the test process (its own CA, real TLS, the v2 endpoints), so they need no network.

Against a live broker, the journey runs the library step by step, as libj's journey does:

```
go run ./internal/journey -dir <identity dir> -broker identity.plus [-token <token>] [-email <address>]
go run ./internal/journey -dir <service identity dir> -name <service agent> -validate 0x<client serial>
```

Without `-token`, and with an empty wallet, it enrolls interactively. `-validate` runs the service side: trust chain, service ID, validation and caching, binding a fake local account, serialization, an intent; it needs a service agent, and renews the service ID in `<dir>/service-id`. `-debug` logs every call to identity + (method and URL), which shows which validations were answered from the cache. `go run ./internal/journey -h` lists every option.

## License

Copyright (c) 2026 Identity Plus, Inc. Released under the [Clear BSD License](LICENSE)
(`BSD-3-Clause-Clear`): you may use, modify and redistribute this library and its command line
interface, in source or binary form, under the conditions in the [LICENSE](LICENSE) file. The
license grants no patent rights.

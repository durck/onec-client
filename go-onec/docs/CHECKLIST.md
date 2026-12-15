# Empty-password audit checklist

`onec checklist` runs the native administrative and infobase checks for native
hosts and the anonymous inventory plus empty-password web-client checks for web
publications. One target list and one JSON report can mix:
- native targets: IPv4 address or ASCII DNS name, optionally with an explicit
  agent port (`host:port`);
- web targets: `http://` or `https://` publication directory URLs.
It writes a JSON report and prints each result to the
console. It uses the existing native and web clients; it needs no installed 1C client
or COM connector. The default anonymous transport runs on Linux and Windows. Current-session
`--transport windows` remains Windows-only and applies only to native targets.
See [compatibility](COMPATIBILITY.md) for the evidence boundary.

## Run

```powershell
# Preview: no DNS/network requests and no report file creation.
./bin/onec.exe checklist --target 192.0.2.10

# Execute against one native IP/DNS name; a leading positional target also works.
./bin/onec.exe checklist audit-host.example --execute --report-file audit.json

# Native target with an explicit agent port.
./bin/onec.exe checklist 192.0.2.10:2540 --execute --report-file audit-port.json

# Web publication target: anonymous inventory plus empty-password web login checks.
./bin/onec.exe checklist --target https://audit-host.example/demo/ru_RU/ --execute --report-file audit-web.json

# Mixed targets in one file, one report.
./bin/onec.exe checklist --targets-file targets.txt --execute --report-file audit-batch.json --fail-on-findings

# Customize nonstandard ports and bounds.
./bin/onec.exe checklist --target 192.0.2.10 --agent-port 2540 --manager-port 2541 --worker-ports 2560-2591 --max-attempts 500 --interval 2s --execute

# Machine-readable final report on stdout; progress remains on stderr.
./bin/onec.exe --output json checklist --targets-file targets.txt --execute

# Route every native stage through SOCKS5, including discovery and role probes.
./bin/onec.exe checklist --targets-file targets.txt --proxy socks5://127.0.0.1:1080 --execute
```

Example `targets.txt` (replace the documentation addresses with audit targets):

```text
# One target per line: IPv4/DNS name, host:port, or http(s) publication URL
192.0.2.10
192.0.2.10:2540
audit-host.example
https://audit-host.example/demo/ru_RU/
```

Blank lines, full-line `#` comments and a UTF-8 BOM are accepted. Input is bounded
to 1 MiB and 4096 distinct targets. DNS names use ASCII/punycode. URLs must carry
an explicit publication path (not just the web-server origin), `/ru_RU/` locale
is allowed as in `web` commands, and userinfo, query strings and fragments are
rejected. CIDRs and IPv6 are rejected; `host:port` without `http(s)://` is a
native target whose explicit `:port` is the agent port override (the manager
port still comes from advertised endpoints or `--manager-port`).
Names are normalized and deduplicated; without a proxy,
each native target is resolved once to one IPv4 address. Aliases resolving to the
same IP and effective agent port are recorded without repeating checks, while
the same IP with different ports is checked separately. This is not enumeration
of every address in a DNS record set. Web targets are deduplicated by normalized
URL and do not use the native IP-alias check.

With `--proxy`, domains are resolved by SOCKS5 for each connection. The client
does not know the selected IP and cannot deduplicate aliases by IP; literal IP
targets retain address pinning. Proxy failure never triggers a direct target
connection. `--proxy` is rejected when the target list contains a web
publication URL because the web client has no SOCKS5 transport. See
[SOCKS5 routing](PROXY.md) for optional authentication and scope.

The default report name is `onec-checklist-<UTC timestamp>.json` in the current
directory. `--report-file` must name a new file in an existing writable directory.
The file is opened before any network request, and existing files are never
overwritten. Ctrl+C and the total timeout preserve partial results after bounded
cleanup. A forced process kill or disk-write failure cannot guarantee a report.

## Checks and discovery

1. Read the central server administrator list on the agent port (default 1540).
   Explicitly test empty username/empty password, then one empty password for
   each discovered administrator with password authentication enabled.
2. Enumerate clusters and repeat the default/named administrator checks for
   each cluster. Read its database inventory using accessible permissions.
3. Probe additional worker ports (default 1560-1591) and enumerate databases on
   confirmed working-process administration interfaces. This can discover
   databases even when administrative inventory is unavailable.
4. For each discovered database, request the prelogin user selection list.
   Test exactly one empty password candidate for each distinct returned name,
   using a fresh connection and the selected password method. Close the context
   and log out after successful authentication.
5. For each web publication target, run the anonymous `web enum` profile first.
   Its findings are recorded as `web_warning` information rows. If inventory is
   incomplete, login checks for that target are skipped. Otherwise read the
   anonymous `e1cib/users` list, record the reported count, and test exactly one
   empty-password web-client login per distinct name using `--auth` (`legacy`,
   `v1` or `v3`; `v2` is native-only and rejected for web targets). Each attempt
   uses a fresh in-memory web client, and logout cleanup gets its own 15-second
   timeout. A confirmed empty password is a `finding`, including when the server
   requires a password change before application startup. Web targets do not run
   HTTP Basic, second-factor, saved-login/QR or application operations.

Listing an object is recorded separately from successful authentication. Empty
administrative credentials that succeeded are reused for subsequent inventory
reads; those reads require additional authentication exchanges. No administrative
mutation, session termination, EPF execution, password change or account change is
part of this command. Authentication attempts can still generate audit events
and affect configured account lockout counters.

Agent, advertised manager and manager-selected worker connections remain on the
resolved target IP, or the supplied name when using proxy DNS. Returned hostnames
do not expand the target list. The first
advertised manager port is used, falling back to `--manager-port` (1541) when no
endpoint is advertised. Database IDs are deduplicated per IP; cluster routes
take precedence over duplicate worker routes. An unavailable selected route is
reported as a gap; it is not silently retried through another route. Distributed
deployments may therefore require additional explicit targets.

`--worker-ports none` disables additional worker discovery, but does not disable
manager-to-worker selection for known databases. Role detection uses anonymous
plain transport; it cannot qualify all protected or experimental-policy endpoints.
Unconfirmed 1C worker interfaces, failed probes and failed cleanup remain visible.

## Bounds and identity

| Option | Default | Meaning |
| --- | --- | --- |
| `--transport` | `anonymous` | Native outer identity; `windows` uses the current OS session |
| `--auth` | `legacy` | Exactly one password method: `legacy`, `v1`, `v2`, `v3`; web targets accept `legacy`, `v1`, `v3` |
| `--insecure` | `false` | Explicitly disable TLS verification for web targets |
| `--allow-http` | `false` | Explicitly allow plaintext HTTP for web targets beyond literal loopback |
| `--client-version` | `8.3.18.1208` | Advertised build, not version detection |
| `--transport-policy` | `plain` | Explicit policy; native27 selectors remain experimental |
| `--timeout` | `20s` | Each operation, at most 5m (3m for web targets); cleanup has a separate bounded timeout |
| `--total-timeout` | `30m` | Whole run, at most 24h |
| `--interval` | `1s` | Minimum interval between credential checks, 0..1m |
| `--max-attempts` | `1000` | Global scheduled credential-check limit, 1..100000 |

Credential checks are sequential. Worker port discovery uses four workers and
up to five seconds per port. There are no password dictionaries, method fallback,
automatic credential retries or context recovery. After a policy, operational or
cleanup failure during a database login, the remaining users in that database
are recorded as unattempted; unrelated databases may continue. The global limit
or cancellation stops remaining work.

The check limit includes default and named administrative checks and infobase
checks, including candidates whose connection failed before login. It does not
count the repeated successful administrative authentication needed for inventory.
`authentication_requested` means the authentication operation was requested,
not proof that a credential-bearing packet reached the peer.

## Read the report

The JSON contains `schema_version`, UTC start/end timestamps, options, coverage,
summary counters and individual results. Rows identify the target/IP, endpoint,
cluster, database, username, check, status and cleanup uncertainty where applicable.
Summary counters describe processed input targets (with `web_targets` for the
web subset), discovered clusters/databases and distinct database or web usernames;
`skipped` counts result rows, not accounts.
The full configured target list remains in `options.targets` after early termination.
Web targets add `web_enum`, `web_warning`, `web_users` and `web_empty_password`
rows; their `target` and `endpoint` identify the publication URL, `http_status`
carries the final login status where available, and native-only fields stay empty.
Web findings retain only sanitized webprobe codes/messages. The web empty-password
list is the anonymous `e1cib/users` roster; an absent,
non-text, failed or empty list is a coverage gap, not a clean result.

| Status | Interpretation |
| --- | --- |
| `finding` | Explicit empty administrative credentials or an empty infobase password were accepted |
| `not_accepted` | The administrative RPC or login was refused; this does not prove a nonempty password |
| `error` | Network, protocol, policy, operation or cleanup failure prevented a reliable result |
| `skipped` | A required check could not run; the reason and remaining count are reported when known |
| `info` | Discovery, alias deduplication or a non-password administrator record |

A finding survives a later read/logout/cleanup error. `cleanup_failed: true`
adds to the error count without erasing that finding. Raw server errors, secret
tokens and credential values are excluded from reports; usernames and deployment
identifiers remain audit data.

`completed: true` means the scheduled checks finished without errors/skips. It
never means all real accounts were enumerated or that the target is secure.
`coverage` is always `discovered_objects_only`: hidden users, inaccessible
databases, other worker ranges and unlisted hosts are outside that inventory.
An empty user list is a coverage gap, not a clean bill of health. A refused login
can reflect a password, account state, policy, licensing or protocol compatibility.

Exit codes: **0** completed (findings allowed by default), **1** incomplete,
report/output failure, or findings with `--fail-on-findings`; **2** invalid CLI
input. Consult the JSON to distinguish findings from incomplete coverage.

## Validation boundary

Checklist orchestration, input validation, reporting, cancellation, limits and
failure handling have offline regression tests for native and web targets. Web
target flows, user-list handling, empty-password classification and cleanup are
covered with synthetic deps and `httptest`/web package tests. This command has not received
a new live end-to-end acceptance run. Existing native live evidence is bounded
to build 8.3.18.1208; SecPswd V1/V3 have synthetic evidence, V2 has schema/synthetic
evidence, and native27 policies remain experimental. Web legacy login/logout has
live evidence on 8.3.18.1208, while web V1/V3 exchange coverage remains synthetic
or partial. Selecting another advertised build does not establish compatibility.
See [authentication acceptance](AUTH-ACCEPTANCE.md).

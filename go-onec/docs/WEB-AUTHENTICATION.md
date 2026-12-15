# Web-publication authentication

`onec web login` performs one explicit username/password login to the web client,
validates the application response and credential proof where applicable, then
logs out. `onec web basic-check` separately checks an HTTP Basic challenge on a
known service-description route. These operations do not use the native TCP
client, SSPI, COM or installed 1C DLLs at runtime.

## Commands

From `go-onec`:

```powershell
# Preview only: no connection, credential read or user-name enumeration.
./bin/onec.exe web login --url https://example.invalid/demo/ru_RU/ --user TestUser

# One login with a hidden password prompt, followed by logout.
./bin/onec.exe web login --url https://example.invalid/demo/ru_RU/ --user TestUser --execute

# Service authentication; the URL is the publication root, without /ru_RU/.
./bin/onec.exe web basic-check --url https://example.invalid/demo/ --user TestUser --execute

# An explicit protocol when the publication's client contract is unavailable.
./bin/onec.exe web login --url https://example.invalid/demo/ru_RU/ --user TestUser --auth v3 --execute
```

`--password-stdin` reads UTF-8 input (maximum 4096 bytes) for automation. Only one
terminal CRLF/LF is stripped; spaces and an empty password are preserved. There
is no password command-line argument, environment lookup, saved-password lookup
or automatic use of the Windows account. Never put passwords or credential
containers in reports or Git. Go strings cannot guarantee zeroization of every
copy; explicit byte buffers and codec state are cleared where possible.

Both commands render readable text on interactive terminals (`--output auto`),
emit JSON to stdout when piped or with `--output json`, and send redacted errors
to stderr. Exit codes are
0 for completed checks/preview/help, 1 for operational/authentication/cleanup
failure, and 2 for invalid arguments. HTTP status, safe reason codes and phase
are retained; response text, credential/proof strings, session identifiers,
cookies and sensitive request URLs are not reported. An invalid password is
not automatically retried, downgraded or tried under another mechanism.

HTTPS with ordinary certificate validation is the default outside literal
loopback IPs. `--allow-http` explicitly permits plaintext HTTP (including a
localhost hostname). `--insecure` explicitly bypasses certificate validation;
the report records that choice. These options do not change system trust.
Legacy query credentials require TLS against a remote server, and server/proxy
request logging should exclude the query: Base64 is not encryption. Likewise,
SecPswd V2/V3 server proof relies on verified TLS to prevent MITM tampering or
forged acceptance; do not rely on server-proof guarantees under `--allow-http`
or `--insecure`.

`--timeout` bounds the CLI operation, including DNS, to at most 3 minutes
(default 45 seconds). Logout receives its own 15-second context even after
cancellation. All requests stay on the supplied origin and publication path;
DNS is resolved once, redirects are never followed, no environment proxy or OS
credentials are used, and HTTP response sizes are bounded. The initial entry
must contain the observed `var VERSION` bootstrap declaration.

## Supported password profiles

| `--auth` | Automatic selection | Wire behavior / verification |
| --- | --- | --- |
| `legacy` | Legacy login route and credential-query construction in the served loader | POST `e1cib/login`, empty body, query Base64 of UTF-8 `username + backspace + password`; application JSON and session required |
| `v1` | Login route and parsed-response `credAns4` access | Preliminary seance, POST settings with C1 and optional S2, JSON credential phases, encrypted final proof |
| `v3` | Login route and parsed-response `credAns6` access | Preliminary seance, versioned POST settings with C1 and optional S2, JSON credential phases, final proof |
| `auto` | Default | Downloads `scripts/mod_main_loader.js?sysver=...` before credentials and recognizes one supported source contract; no build-number allowlist |

The web asset build is propagated as a request/cache selector; it does not
select the credential codec or independently identify the backend worker build.
The loader is read with the existing size, timeout and origin limits and is
never executed. These are narrow source signatures, not a general JavaScript
interpreter or proof of server compatibility. An unavailable, unknown or mixed
contract stops automatic login before credentials. Explicit `legacy`, `v1` or
`v3` skips contract discovery; failed authentication never tries another method.
V2 has no confirmed caller in the inspected browser
builds and is not exposed as a web-login mode. Older browser legacy code has
Unicode edge cases; this implementation sends canonical UTF-8 and unfolded
Base64, rather than reproducing historical browser encoding defects.

Modern login first requires a structured HTTP-402 challenge with a valid,
nonzero application seance ID. Cookies are retained in a fresh in-memory jar.
Ordinary requests use the complete `vrs-session` token; login's `sid` is the
UUID or the UUID prefix decoded from an opaque token. Credential phases use
fresh randomness from the existing `secpswd` package. A malformed/early proof,
ambiguous document or missing session fails the operation. The server's
application response must contain the observed `user` and `config` fields;
their specific value types are not assumed. A 200 HTML page is not a login.

Reports distinguish `credentials_submitted`, `authenticated`,
`authentication_not_required`, `application_ready` and `session_present`. A
preliminary anonymous acceptance does not prove the supplied password, so
`credentials_submitted` stays false and `authentication_not_required` is true.
`application_ready` means login/password policy permits further application
startup, not that forms or configuration startup have already executed.

Password-policy statuses 2/4/6 produce `password_change_required` after
authentication; the CLI still cleans up the session and changes no password.
Unknown policy statuses fail closed. Standard 2FA and external-factor requests
are recognized as explicit `second_factor_required` or
`external_second_factor_required` outcomes; this release does not submit a
second factor, resend a code or approve an external challenge. OIDC/OpenID,
QR/email authentication, saved-login tokens, HTTP NTLM/Kerberos and password
change workflows are not implemented. A publication requiring those mechanisms
returns an explicit failure instead of being reported as authenticated.

## Bounded web login batch

`onec web login-batch` checks supplied usernames and passwords against one
publication directory using the same validation and logout path as
`onec web login`. Every attempt gets a fresh in-memory client and cookie jar,
one `Login`, a `Logout` whenever any session is present (including after proof,
password-policy and second-factor failures), and `Close`. Requests stay on the
supplied origin with pinned DNS, no redirects, no environment proxy and bounded
response sizes. There is no connection or session reuse, no automatic retry or
fallback, and no application-data, EPF or password-change operation.

```powershell
# Offline preview reads the supplied files, including the password file.
./bin/onec.exe web login-batch --url https://example.invalid/demo/ru_RU/ --mode paired --users-file users.txt --passwords-file passwords.txt

# Execute the reviewed plan and write a new JSONL report.
./bin/onec.exe web login-batch --url https://example.invalid/demo/ru_RU/ --mode matrix --users-file users.txt --passwords-file passwords.txt --workers 4 --interval 1s --execute --report-file test-results/web-batch.jsonl

# Execute the reviewed plan with user names from the anonymous users endpoint.
./bin/onec.exe web login-batch --url https://example.invalid/demo/ru_RU/ --mode paired --users-source users --passwords-file passwords.txt --execute --report-file test-results/web-batch.jsonl

# One shared password for every user.
./bin/onec.exe web login-batch --url https://example.invalid/demo/ru_RU/ --mode shared --users-file users.txt --password-stdin --execute
```

Input modes, file limits (16 MiB, 10,000 records, 4,096-byte passwords,
256-code-point users), duplicate-user rejection, `--max-attempts` (default 1000,
ceiling 100000), `--workers` (1..16), `--interval` (0..1h) and `--timeout`
(default 45s per attempt, at most 3m) follow the same rules as
[`login-batch`](LOGIN-BATCH.md). Dispatch order is identical: user 1 with
passwords 1..P, then user 2, and so on. With one worker the interval pauses after
each completed attempt; with several workers it spaces dispatches globally.
**Password file access during preview.** Preview opens and validates any
supplied password file, including a one-line file. In that case the plan sets
both `password_file_read` and `credentials_read` to `true`. Without a password
file both fields are `false` in preview. Preview never reads stdin, prompts for
a password, connects to a server or prints password values.

`--users-source file` is the default and requires `--users-file`.
`--users-source users` instead reads the publication's anonymous
`e1cib/users` route once with `--execute`, before the password prompt and before
any login attempt. The expected representation is the same as the native
prelogin list: `text/plain`, one account name per line, CRLF or LF, names may
contain spaces. Names are preserved without trimming; blank lines are skipped;
control characters, names over 256 characters, more than 1000 names, more than
64 KiB and case-insensitive duplicates are rejected. With the users-endpoint
source the offline preview cannot know the user count or planned attempts and
reports `users_known=false`; the applied plan records `users_source=users`, the
fetched `users` count and `attempts`. A failed or malformed user-list read stops
the command before any password prompt, attempt or report file is created.
Reports still contain the checked usernames, so treat batch reports as account
inventory; inventory mode (`web enum`) retains only the count.

`--auth` defaults to
`auto`; automatic selection downloads the loader for each attempt and stops
before credentials if its contract is unknown or ambiguous. Explicit `legacy`,
`v1` or `v3` skips contract discovery. `--insecure` and `--allow-http` keep the
same explicit limits and reporting as `web login`.

JSONL reports contain a `plan`, per-attempt records and a `summary`; CSV contains
a header and the same attempt rows with the JSON summary on stderr. Attempt
records include username, one-based line numbers, resolved `method`,
`web_version`, `status`, `http_status`, safe `error_kind`/`error_operation`/
`error_reason`, `credentials_submitted`, `login_confirmed`,
`application_ready`, `logout_attempted`, `logout_confirmed`, `client_closed`,
`cleanup_error` and `duration_ms`. Reports never contain passwords, credential
proofs, session identifiers, cookies or raw server error bodies. CSV usernames
starting with a formula marker after spaces are prefixed with an apostrophe.

| Status | Meaning and continuation |
| --- | --- |
| `accepted` | Credentials confirmed and application startup permitted; cleanup also succeeded |
| `password_change_required` | Credentials confirmed, but application startup requires a password change; continue, no change is performed |
| `not_accepted` | Final login stage returned HTTP 401/402 after credentials were submitted; continue with the next combination |
| `authentication_not_required` | Publication accepted the attempt anonymously; supplied password was not verified; stop |
| `second_factor_required`, `external_second_factor_required` | Server requires another factor; no factor is submitted; stop |
| `policy_or_limit` | HTTP 403/423/429; stop the entire batch |
| `connection_failed` | DNS, TLS or bootstrap client creation failed; stop without a credential verdict |
| `timeout`, `cancelled`, `network_error` | Operational failure; stop |
| `unexpected_http_status`, `protocol_or_io_error`, `unconfirmed_login` | Outcome could not be established; stop |
| `cleanup_failed` | Logout or local close was incomplete; stop even if login was confirmed |

`not_accepted` requires both submitted credentials and a final HTTP 401/402 from
the login stage; an earlier 401 or an unknown loader contract is not a password
refusal. Credential-proof, ambiguous-document and session errors stop the batch
instead of being reported as wrong passwords. Anonymous acceptance and second
factors are never reported as authenticated. On any non-continuing status the
coordinator stops dispatch, cancels active attempts and waits for their
independent 15-second logout/cleanup. Ctrl+C follows the same cleanup path and
does not resume automatically.

Exit 0 means all planned attempts were recorded and the run completed, even when
some credentials were not accepted. Operational, input, report or cleanup failure
returns nonzero; inspect `started`, `recorded`, `accepted`, `not_accepted`,
`errors`, `cleanup_errors`, `completed` and `stopped_reason` in the summary.
Live acceptance is bounded to the same server builds as `web login`: legacy
login/logout is confirmed on **8.3.18.1208**, while V1/V3 exchange coverage
remains synthetic or partial as described under compatibility below.

## HTTP Basic is a separate check

The default resource is `odata/standard.odata/$metadata`; `--resource` also
accepts the OData root, `hs/`, `ws/` or `ws/<name>?wsdl`. Arbitrary application
methods, entity queries and SOAP operations are not invoked.

The command first requests the resource anonymously. Only an HTTP 401 offering
Basic permits one credentialed retry to that exact URL. Cookies from the
anonymous response are not reused, so a cookie cannot mask the password check.
An initially public 2xx response yields `authentication_not_required=true` and
does not validate the supplied password. A 2xx after the challenge records
`challenge_satisfied=true`; no web-client application session is established.
403/404 after credentials remain inconclusive for password validity and fail
the check. Basic here does not supply a second, separately configured IIS
credential layer for `web login`.

1C may request Basic itself after IIS accepts anonymous access. This is a
standard platform behavior, distinct from enabling the IIS Basic module.
See [official 1C setup/authentication documentation](https://1c-dn.com/anticrisis/tools-and-technologies/embedded-web-client/setting-up/).

## Library lifecycle

`webauth.New(ctx, Config)` discovers the entry build; `Login(ctx, Credentials)`
attempts authentication once. A successful client retains an in-memory session
for `About(ctx)` and future supported application operations. `About` returns
private JSON to the caller without logging it. There is no token-export/import
API, captured-token replay or session persistence on disk.

Call `Logout` on every exit path if `SessionPresent()` is true, including failed
credential-proof validation and password-policy requirements. A non-200/201/204
or exception reply is an unconfirmed cleanup. `Close` releases local transport,
cookies and session references; it does not claim remote logout. Methods are
serialized and a second login attempt requires a new client.

```go
client, err := webauth.New(ctx, webauth.Config{URL: publicationURL})
if err != nil { return err }
defer client.Close()
result, loginErr := client.Login(ctx, webauth.Credentials{
    Username: knownUser, Password: suppliedPassword, Method: "auto",
})
// Use result to distinguish authentication from application policy.
_ = result
cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
defer cancel()
return errors.Join(loginErr, client.Logout(cleanupCtx))
```

## Compatibility

Live legacy web login/logout is confirmed on **8.3.18.1208**. HTTP Basic service
authentication has separate acceptance on **8.3.18.1208** and **8.3.27.2342**.
V1/V3 application exchanges have synthetic validation; the build-27 V3 live
exchange ended with a license-unavailable response, without final login proof.

Static loader comparison across eight client builds does not establish support
for every server or publication setting. HTTP Basic success remains separate
from application login. See [compatibility](COMPATIBILITY.md) for the full matrix.

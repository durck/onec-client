# Console workflow

Run examples from `go-onec` after the [build step](../../README.md#quick-start).
For the command list, see the [command guide](../README.md).

## Help and wizard

```powershell
./bin/onec.exe --help
./bin/onec.exe help login
./bin/onec.exe --verbose help login
./bin/onec.exe wizard
```

Help groups options by purpose. Use `--verbose` for credential providers and
advanced options. The wizard offers the audit checklist, native and web login,
user and database lists, port checks, EPF calls and the form workbench,
cluster and session lists, and web inventory.

1. Choose an action and enter its parameters.
2. Review the offline preview. The wizard prints the reusable command only
   after the preview succeeds.
3. Choose **1** to execute once, **2** to start again, or Enter/**0** to exit.

During setup and review, type `:back` to return to the task list or `:quit`
to exit. Numbered menus also accept `b` and `q`. In text fields, those letters
are literal values. The hidden password prompt starts after confirmation and
does not interpret wizard commands.

On Linux the wizard offers password login; current-session Windows login is
available only on Windows. Native tasks offer an optional SOCKS5 URL and credential environment-variable
name. The checklist accepts one host or a file and an optional new report path.
No secret environment value is read during setup.

The wizard requires terminal stdin and never starts automatically in a pipe.
Passwords use a hidden prompt only after execution is selected and are absent
from the reusable command. It writes no settings or connection history.
EPF opening approval is a separate decision: the wizard does not grant it;
use a reviewed direct command with `--confirm-open` when needed.

## Output

Global options go **before** the command:

```powershell
./bin/onec.exe --output json infobases --worker 127.0.0.1:1560
./bin/onec.exe --color never --verbose help epf run
```

| Option | Behavior |
| --- | --- |
| `--output auto` | Readable terminal reports; existing JSON reports stay JSON when redirected |
| `--output text` | Readable sections even when redirected |
| `--output json` | Machine-readable reports |
| `--color auto` | Terminal accents; honors `NO_COLOR` and `TERM=dumb` |
| `--color always` / `never` | Force or disable accents |
| `--verbose` | All help options and complete report details/rows |

`ports`, `web enum` and `inspect` retain their default tables unless JSON is
requested. File reports and explicit JSONL/CSV batch streams keep their formats.
JSON has no ANSI decoration; diagnostics go to stderr. Syntax errors exit 2;
operation failures exit 1. Compact lists show 20 rows and report omissions;
use verbose or JSON output for all rows. Decimal/integer JSON values retain
precision, and untrusted strings are escaped for terminal display.

## Canonical option names

| Option | Meaning |
| --- | --- |
| `--manager` | Cluster manager host:port |
| `--database` | Infobase name |
| `--file` | EPF path |
| `--upload-mode` | EPF upload route |
| `--allow-edit` | Supported workbench field edits/context calls |
| `--session-timeout` | Browser session lifetime |
| `--report-file` | New report file path (`checklist`, `login-batch`, `web login-batch`, `auth-check`, `web enum`) |
| `--execute` | Perform the network operation |

Use `--execute=false` to set the boolean option to false. Network previews do
not read EPFs, prompt for interactive credentials or connect. Both native and
web batch previews read supplied username and password files for local
validation. `web login-batch --users-source users` reports an unknown
user/attempt count in preview and reads `e1cib/users` only with `--execute`.
`--timeout` bounds the operation; `--session-timeout` separately bounds the
browser session. Checklist targets may be native `IPv4`/DNS names with an
optional `:agent-port` or `http(s)://publication/dir/` URLs, mixed in one input.

## Tab completion

Enable completion for the current PowerShell session:

```powershell
./bin/onec.exe completion powershell | Out-String | Invoke-Expression
```

For `onec` on PATH in other shells:

```sh
source <(onec completion bash)
# Zsh, after compinit:
source <(onec completion zsh)
# Fish:
onec completion fish | source
```

Completion uses offline command/flag definitions and common enum values. It
neither connects nor reads credentials or changes a shell profile.

## Workbench and verification

See [EPF workbench](EPF-WORKBENCH.md) for browser controls and supported forms.
`go test ./cmd/onec` checks wizard previews,
execution/cancellation, pipes, aliases, completion, output and redaction without
a live server. [Project verification](../../CONTRIBUTING.md) runs the full suite.

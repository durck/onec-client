# Changelog

## [Unreleased]

### Added

- Bounded `onec web login-batch` for checking supplied credentials against one
  web publication: explicit `shared`/`paired`/`matrix` input modes, local or
  anonymous-users-endpoint user lists, workers, dispatch interval, per-attempt
  timeout, JSONL/CSV reports, independent logout and cleanup for every used
  session, and explicit stop statuses for policy, second-factor, protocol and
  transport failures.
- `onec web enum` now parses the anonymous `text/plain` users list, reports the
  account count in text, JSON and `--report-file` output, and still retains no
  account names.
- `onec checklist` now accepts native targets with an explicit agent port
  (`host:port`) and `http(s)://publication/dir/` web publication targets in the
  same target list and report. Web targets run anonymous inventory, the
  published user list and empty-password web-client login checks with explicit
  logout cleanup; `--insecure` and `--allow-http` gate web TLS/HTTP choices.

### Changed

- Simplified CLI flags to single canonical names (`--execute`, `--manager`,
  `--database`, `--file`, `--upload-mode`, `--allow-edit`, `--session-timeout`,
  `--report-file`), removed legacy aliases and dead command-specific flags,
  surfaced everyday options (`--assets`, `--insecure`, `--allow-http`, `--roles`,
  `--local-process`) in default help, and added typed placeholders plus a clear
  error hint for misplaced global options.
- Upgraded `onec wizard` with `:back` / `0` back navigation, password protocol
  selection (`legacy|v1|v2|v3`), and `epf ui`, `admin sessions` and `web login`
  workflows.
- Translated the EPF browser workbench (`epf ui`) to English and added automatic
  argument scaffolding with live count badges, typed field hints, one-click edit
  reset, clickable method selection, result copy, call counter and `Ctrl+Enter`.

### Fixed

- Ignore redacted user-list metadata when comparing older web reports to
  avoid false change warnings.
- Omit user-list body metadata from inventory reports, including error
  responses. Disclose password file access in web preview output and help.
- Validate wizard input before printing reusable commands to keep rejected
  publication URLs out of diagnostics. Clarify how to cancel from text fields.
- Ignore repeated EPF call shortcuts while held, enable reset on the first edit,
  count arguments from the active JSON draft and report clipboard failures.
- Keep same-name EPF functions in their own call scopes and preserve drafts
  across no-context calls. Document explicit opening confirmation in the UI.
- Preserve request sequences and allow form cleanup after cancellation before
  transmission. Retire the form context if the transport fails before writing.
- Stop the username prompt when prelogin selection is interrupted.
- Preserve submitted scalar form values omitted from a partial exception-recovery
  response; server-returned values still take precedence and invalid recovery
  retires the context.
- Report accepted web credentials independently of application readiness when
  password policy requires a password change.

## [0.1.0] - 2026-11-20

### Added

- Pure Go anonymous NTLM transport on Linux, including checklist discovery,
  native role checks and administrator/database inventory. Added explicit
  anonymous library factory, platform-aware CLI defaults and Linux runtime
  verification against local synthetic peers. Windows session identity remains
  Windows-only; no new real-server compatibility claim is made.

- Host/list audit checklist for empty server and cluster credentials and empty
  passwords of discovered infobase users; JSON reports, console progress,
  bounded attempts and explicit incomplete-coverage results.
- SOCKS5 routing for native commands and all checklist stages, with remote
  target DNS, optional environment-backed authentication and no direct fallback.
- Guided console setup, grouped command help, text/JSON output and shell
  completion for PowerShell, Bash, Zsh and Fish.
- Native login/logout, prelogin user/settings discovery, database enumeration,
  port discovery and bounded supplied-credential checks.
- Native administration inventory and explicitly selected management operations;
  web publication inventory, application authentication and HTTP Basic checks.
- Supported EPF server calls, form workbench, module-image retrieval and
  offline traffic/lifecycle tools, with controlled fixtures and library APIs.
- Explicit experimental native27 transport policies. No new real-server
  acceptance is implied by selecting a policy or advertised version.

### Changed

- Put the audit workflow first in help and the wizard; unify English prompts,
  command examples, option groups and documentation navigation. Show readable
  durations and port ranges; keep caller-supplied report paths without adding a
  workstation prefix. Live checks require explicit execution.

### Fixed

- Keep proxy failures distinct from target connection refusals.
- Preserve synchronized framing and cleanup errors across cancellation and setup
  failures. Limit context-release recovery to the recognized credential-free
  refusal; never replay credential exchanges or application operations.
- Encode native HTTP continuation chunks correctly across the 16 KiB boundary.
- Redact native server exception payloads while retaining operation outcomes.

### Validation

- Offline synthetic peers and pinned fixtures cover protocol, authentication,
  cleanup, CLI, checklist and proxy behavior. Native live evidence is bounded to
  8.3.18.1208. See [compatibility](docs/COMPATIBILITY.md) for per-feature limits.

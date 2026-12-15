package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"onec/webauth"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type webBatchSession interface {
	Login(context.Context, webauth.Credentials) (webauth.LoginResult, error)
	Logout(context.Context) error
	SessionPresent() bool
	Close() error
}

type webBatchDial func(context.Context, webauth.Config) (webBatchSession, error)
type webUsersFetcher func(context.Context, webauth.Config) ([]string, error)

type batchWebAttempt struct {
	Event                     string `json:"event"`
	Attempt                   int    `json:"attempt"`
	Worker                    int    `json:"worker"`
	UserLine                  int    `json:"user_line"`
	PasswordLine              int    `json:"password_line"`
	Username                  string `json:"username"`
	Method                    string `json:"method,omitempty"`
	WebVersion                string `json:"web_version,omitempty"`
	Status                    string `json:"status"`
	HTTPStatus                int    `json:"http_status,omitempty"`
	ErrorKind                 string `json:"error_kind,omitempty"`
	ErrorOperation            string `json:"error_operation,omitempty"`
	ErrorReason               int    `json:"error_reason,omitempty"`
	CredentialsSubmitted      bool   `json:"credentials_submitted"`
	LoginConfirmed            bool   `json:"login_confirmed"`
	ApplicationReady          bool   `json:"application_ready"`
	AuthenticationNotRequired bool   `json:"authentication_not_required,omitempty"`
	LogoutAttempted           bool   `json:"logout_attempted"`
	LogoutConfirmed           bool   `json:"logout_confirmed"`
	ClientClosed              bool   `json:"client_closed"`
	CleanupError              bool   `json:"cleanup_error"`
	DurationMS                int64  `json:"duration_ms"`
}

type batchWebSummary struct {
	Event         string `json:"event"`
	Planned       int    `json:"planned"`
	Started       int    `json:"started"`
	Recorded      int    `json:"recorded"`
	CleanupErrors int    `json:"cleanup_errors"`
	Accepted      int    `json:"accepted"`
	NotAccepted   int    `json:"not_accepted"`
	Errors        int    `json:"errors"`
	Completed     bool   `json:"completed"`
	StoppedReason string `json:"stopped_reason,omitempty"`
}

type webBatchResult struct {
	record  *batchWebAttempt
	done    bool
	refused bool
}

func (b batchInputs) webAt(index int, method string) (webauth.Credentials, int, int) {
	user, password, userLine, passwordLine := b.pair(index)
	return webauth.Credentials{Username: user, Password: password, Method: method}, userLine, passwordLine
}

func batchWebContextStatus(parent, attempt context.Context) string {
	if parent.Err() != nil {
		return "cancelled"
	}
	if errors.Is(attempt.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return ""
}

// Any failure to establish the publication client is operational: it does not
// establish anything about the supplied credentials.
func batchWebConnectStatus(err error, parent, attempt context.Context) (string, int) {
	var webErr *webauth.Error
	isWeb := errors.As(err, &webErr)
	transport := !isWeb || webErr.Kind == "dns_failed" || webErr.Kind == "transport_failed" || webErr.Kind == "incomplete_response"
	if transport {
		if status := batchWebContextStatus(parent, attempt); status != "" {
			return status, 0
		}
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled", 0
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", 0
	}
	if isWeb {
		switch webErr.Status {
		case 403, 423, 429:
			return "policy_or_limit", webErr.Status
		}
		if webErr.Status != 0 {
			return "unexpected_http_status", webErr.Status
		}
		switch webErr.Kind {
		case "dns_failed", "transport_failed", "incomplete_response":
			return "connection_failed", 0
		}
		return "protocol_or_io_error", 0
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "timeout", 0
		}
		return "network_error", 0
	}
	return "connection_failed", 0
}

// Only a 401/402 received after credentials were actually submitted is treated
// as a refusal to continue the batch. Anonymous acceptance, second factors,
// password policy failures and proof/contract errors are not password verdicts.
func batchWebLoginStatus(result webauth.LoginResult, err error, parent, attempt context.Context) (string, int, bool) {
	if err == nil {
		switch {
		case result.AuthenticationNotRequired:
			return "authentication_not_required", 0, false
		case result.Authenticated && result.ApplicationReady:
			return "accepted", 0, true
		default:
			return "unconfirmed_login", 0, false
		}
	}
	var webErr *webauth.Error
	isWeb := errors.As(err, &webErr)
	if !isWeb || webErr.Kind == "transport_failed" || webErr.Kind == "incomplete_response" {
		if status := batchWebContextStatus(parent, attempt); status != "" {
			return status, 0, false
		}
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled", 0, false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout", 0, false
	}
	if isWeb {
		if result.Authenticated && webErr.Kind == "password_change_required" {
			return "password_change_required", webErr.Status, true
		}
		if result.CredentialsSubmitted && (webErr.Kind == "authentication_refused" || webErr.Kind == "http_auth_required_or_refused") {
			return "not_accepted", webErr.Status, true
		}
		if webErr.Kind == "second_factor_required" || webErr.Kind == "external_second_factor_required" {
			return webErr.Kind, webErr.Status, false
		}
		switch webErr.Status {
		case 403, 423, 429:
			return "policy_or_limit", webErr.Status, false
		}
		if webErr.Status != 0 {
			return "unexpected_http_status", webErr.Status, false
		}
		return "protocol_or_io_error", 0, false
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "timeout", 0, false
		}
		return "network_error", 0, false
	}
	return "protocol_or_io_error", 0, false
}

func setWebBatchError(record *batchWebAttempt, err error) {
	if err == nil {
		return
	}
	var webErr *webauth.Error
	if errors.As(err, &webErr) {
		record.ErrorKind, record.ErrorOperation, record.ErrorReason = webErr.Kind, webErr.Operation, webErr.Reason
		if record.HTTPStatus == 0 && webErr.Status != 0 {
			record.HTTPStatus = webErr.Status
		}
	}
}

// Every attempt uses a fresh web client and the same bounded worker model as the
// native batch. Each owned client is logged out when it holds a session and is
// always closed; no application operation or password change is performed.
func webBatchWorker(ctx context.Context, cancel context.CancelCauseFunc, worker int, cfg webauth.Config,
	method string, input batchInputs, jobs <-chan int, results chan<- webBatchResult, dial webBatchDial) {
	for index := range jobs {
		if ctx.Err() != nil {
			results <- webBatchResult{done: true}
			continue
		}
		started := time.Now()
		credentials, userLine, passwordLine := input.webAt(index, method)
		r := batchWebAttempt{Event: "attempt", Attempt: index + 1, Worker: worker,
			UserLine: userLine, PasswordLine: passwordLine, Username: credentials.Username}
		attemptCtx, stopAttempt := context.WithTimeout(ctx, cfg.Timeout)
		client, dialErr := dial(attemptCtx, cfg)
		proceed, refused := false, false
		if dialErr != nil || client == nil {
			if dialErr == nil {
				dialErr = errors.New("web client unavailable")
			}
			r.Status, r.HTTPStatus = batchWebConnectStatus(dialErr, ctx, attemptCtx)
			setWebBatchError(&r, dialErr)
		} else {
			result, loginErr := client.Login(attemptCtx, credentials)
			credentials = webauth.Credentials{}
			r.Method, r.WebVersion = result.Method, result.WebVersion
			r.CredentialsSubmitted = result.CredentialsSubmitted
			r.LoginConfirmed = result.Authenticated
			r.ApplicationReady = result.ApplicationReady
			r.AuthenticationNotRequired = result.AuthenticationNotRequired
			r.Status, r.HTTPStatus, proceed = batchWebLoginStatus(result, loginErr, ctx, attemptCtx)
			setWebBatchError(&r, loginErr)
			refused = r.Status == "not_accepted"
		}
		credentials = webauth.Credentials{}
		stopAttempt()
		// Stop dispatch before potentially slow logout cleanup of a failure.
		if !proceed {
			cancel(batchStop(r.Status))
		}
		if client != nil {
			needed := client.SessionPresent()
			r.LogoutAttempted = needed
			var logoutErr, closeErr error
			if needed {
				// Cleanup keeps its own deadline even after cancellation.
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 15*time.Second)
				logoutErr = client.Logout(cleanupCtx)
				cleanupCancel()
				r.LogoutConfirmed = logoutErr == nil
			}
			closeErr = client.Close()
			r.ClientClosed = closeErr == nil
			if logoutErr != nil || closeErr != nil {
				r.CleanupError = true
				r.Status = "cleanup_failed"
				cancel(batchStop(r.Status))
			}
		}
		r.DurationMS = time.Since(started).Milliseconds()
		results <- webBatchResult{record: &r, done: true, refused: refused}
	}
}

func executeWebLoginBatch(ctx context.Context, cfg webauth.Config, method string, input batchInputs,
	interval time.Duration, emit func(batchWebAttempt) error, dial webBatchDial, workers int) (batchWebSummary, error) {
	total, err := input.validate(batchMaxAttempts)
	summary := batchWebSummary{Event: "summary", Planned: total}
	if err != nil {
		return summary, err
	}
	if workers < 1 || workers > 16 {
		return summary, errors.New("--workers must be between 1 and 16")
	}
	if interval < 0 || interval > time.Hour || cfg.Timeout <= 0 {
		return summary, errors.New("invalid batch interval or timeout")
	}
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan int)
	results := make(chan webBatchResult, workers)
	var group sync.WaitGroup
	for i := 1; i <= workers; i++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			webBatchWorker(runCtx, cancel, worker, cfg, method, input, jobs, results, dial)
		}(i)
	}
	go func() { group.Wait(); close(results) }()
	active, next := 0, 0
	closedJobs, reportFailed := false, false
	var nextAt time.Time
	cancelled := runCtx.Done()
	for {
		if !closedJobs && (runCtx.Err() != nil || next == total) {
			close(jobs)
			closedJobs = true
			cancelled = nil
		}
		var dispatch chan int
		var tick <-chan time.Time
		var timer *time.Timer
		if !closedJobs && active < workers {
			if delay := time.Until(nextAt); delay > 0 {
				timer = time.NewTimer(delay)
				tick = timer.C
			} else {
				dispatch = jobs
			}
		}
		select {
		case dispatch <- next:
			next++
			active++
			nextAt = time.Now().Add(interval)
		case <-tick:
		case <-cancelled:
		case result, ok := <-results:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				if reportFailed {
					summary.StoppedReason = "report_write_failed"
				} else if cause := context.Cause(runCtx); cause != nil {
					if reason, ok := cause.(batchStop); ok {
						summary.StoppedReason = string(reason)
					} else {
						summary.StoppedReason = "cancelled"
					}
				}
				summary.Completed = summary.StoppedReason == "" && summary.Recorded == total
				if !summary.Completed {
					return summary, errors.New("batch stopped after web client cleanup; inspect the sanitized report")
				}
				return summary, nil
			}
			if result.done {
				active--
				if workers == 1 {
					nextAt = time.Now().Add(interval)
				}
			}
			if result.record == nil {
				continue
			}
			r := *result.record
			if r.CleanupError {
				summary.CleanupErrors++
			}
			if r.Event == "attempt" {
				summary.Started++
				if r.LoginConfirmed {
					summary.Accepted++
				} else if r.Status == "not_accepted" || result.refused {
					summary.NotAccepted++
				} else if r.Status != "accepted" {
					summary.Errors++
				}
			}
			if !reportFailed {
				if err := emit(r); err != nil {
					reportFailed = true
					cancel(batchStop("report_write_failed"))
				} else if r.Event == "attempt" {
					summary.Recorded++
				}
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func runWebLoginBatch(args []string, out, diagnostic io.Writer) (resultErr error) {
	dial := func(ctx context.Context, cfg webauth.Config) (webBatchSession, error) {
		client, err := webauth.New(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return client, nil
	}
	return runWebLoginBatchWith(args, out, diagnostic, webauth.Users, dial)
}

func runWebLoginBatchWith(args []string, out, diagnostic io.Writer, fetchUsers webUsersFetcher, dial webBatchDial) (resultErr error) {
	f := flag.NewFlagSet("onec web login-batch", flag.ContinueOnError)
	f.SetOutput(out)
	f.Usage = func() {
		fmt.Fprintln(out, "Usage: onec web login-batch --url https://example.invalid/demo/ru_RU/ --mode shared|paired|matrix (--users-file users.txt | --users-source users) [--passwords-file passwords.txt] --execute\nChecks supplied web-client credentials with bounded workers, independent logout and cleanup.\nNo application operations or password changes. Preview reads supplied files, including password files, for local validation.\nIt does not connect, read stdin or prompt for a password.")
		printFlagGroups(f, out)
	}
	var cfg webauth.Config
	var mode, auth, usersSource, usersPath, passwordsPath, reportPath, format string
	var interval time.Duration
	var limit, workers int
	var apply, passwordStdin bool
	f.StringVar(&cfg.URL, "url", "", "known publication directory; optionally ending in /ru_RU/ (required)")
	f.StringVar(&mode, "mode", "", "shared, paired (matching lines), or matrix (all combinations); required")
	f.StringVar(&auth, "auth", "auto", "auto (served web-client contract), legacy, v1 or v3; no fallback")
	f.StringVar(&usersSource, "users-source", "file", "user names from file or the publication's anonymous users list")
	f.StringVar(&usersPath, "users-file", "", "UTF-8 usernames, one per line; required with --users-source file")
	f.StringVar(&passwordsPath, "passwords-file", "", "UTF-8 passwords, one per line; shared mode requires one line")
	f.BoolVar(&passwordStdin, "password-stdin", false, "read the shared password from stdin; shared mode only")
	f.StringVar(&reportPath, "report-file", "", "create a new report file; existing files are never overwritten")
	f.StringVar(&format, "format", "jsonl", "report format: jsonl or csv")
	f.DurationVar(&interval, "interval", time.Second, "global dispatch spacing; with one worker, pause after each attempt")
	f.IntVar(&limit, "max-attempts", 1000, "maximum planned attempts, 1..100000")
	f.IntVar(&workers, "workers", 1, "maximum concurrent attempts, 1..16")
	f.BoolVar(&apply, "execute", false, "perform the planned attempts; otherwise preview only")
	f.DurationVar(&cfg.Timeout, "timeout", 45*time.Second, "timeout for each login attempt; logout has its own 15s timeout")
	f.BoolVar(&cfg.Insecure, "insecure", false, "explicitly disable server certificate verification for this run")
	f.BoolVar(&cfg.AllowHTTP, "allow-http", false, "explicitly permit unencrypted HTTP beyond literal loopback addresses")
	if help, err := parseCommandFlags(f, args); help || err != nil {
		return err
	}
	if mode != "shared" && mode != "paired" && mode != "matrix" {
		return webUsage(errors.New("explicit --mode shared|paired|matrix is required"))
	}
	if auth != "auto" && auth != "legacy" && auth != "v1" && auth != "v3" {
		return webUsage(errors.New("--auth must be auto, legacy, v1 or v3"))
	}
	if usersSource != "file" && usersSource != "users" {
		return webUsage(errors.New("--users-source must be file or users"))
	}
	if usersSource == "file" && usersPath == "" {
		return webUsage(errors.New("--users-source file requires --users-file"))
	}
	if usersSource == "users" && usersPath != "" {
		return webUsage(errors.New("--users-file cannot be combined with --users-source users"))
	}
	if (mode != "shared" && passwordsPath == "") ||
		(passwordStdin && (mode != "shared" || passwordsPath != "")) {
		return webUsage(errors.New("provide a password source compatible with the selected mode"))
	}
	if format != "jsonl" && format != "csv" {
		return webUsage(errors.New("--format must be jsonl or csv"))
	}
	if interval < 0 || interval > time.Hour {
		return webUsage(errors.New("--interval must be between 0 and 1h"))
	}
	if workers < 1 || workers > 16 {
		return webUsage(errors.New("--workers must be between 1 and 16"))
	}
	if cfg.Timeout <= 0 {
		return webUsage(errors.New("timeout must be positive"))
	}
	if err := webauth.ValidateConfig(cfg); err != nil {
		return webUsage(err)
	}
	var err error
	var users []string
	if usersSource == "file" {
		users, err = loadBatchLines(usersPath, "users")
		if err != nil {
			return err
		}
	}
	passwords := []string{""} // Placeholder for shared input, never used to connect.
	if passwordsPath != "" {
		passwords, err = loadBatchLines(passwordsPath, "passwords")
		if err != nil {
			return err
		}
	}
	input := batchInputs{mode: mode, users: users, passwords: passwords}
	defer func() { clear(input.passwords) }()
	usersKnown := usersSource == "file"
	count := 0
	if usersKnown {
		if count, err = input.validate(limit); err != nil {
			return err
		}
	}
	plan := map[string]any{
		"mode": "preview", "event": "plan", "operation": "web login-batch", "url": cfg.URL,
		"authentication": auth, "batch_mode": mode, "users_source": usersSource, "users_known": usersKnown,
		"password_records": len(passwords),
		"interval":         interval.String(), "report_format": format, "workers": workers,
		"password_file_read": passwordsPath != "", "password_input_required": passwordsPath == "",
		"network_requests_sent": false, "credentials_read": passwordsPath != "",
		"tls_verification_disabled": cfg.Insecure, "allow_http": cfg.AllowHTTP,
		"logout_planned": true, "account_change_planned": false, "business_calls_planned": false,
	}
	if usersKnown {
		plan["users"], plan["attempts"] = len(users), count
	}
	if !apply {
		return writePreview(out, plan)
	}
	ctx, stop := commandSignalContext()
	defer stop()
	if usersSource == "users" {
		fetchCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		names, fetchErr := fetchUsers(fetchCtx, cfg)
		cancel()
		if fetchErr != nil {
			return errors.Join(errors.New("cannot read the anonymous user list from the publication"), fetchErr)
		}
		if users, err = validateBatchValues(names, "users"); err != nil {
			return err
		}
		if len(users) == 0 {
			return errors.New("the anonymous users endpoint returned no account names")
		}
		input.users = users
		if count, err = input.validate(limit); err != nil {
			return err
		}
		plan["users_known"], plan["users"], plan["attempts"] = true, len(users), count
	}
	if passwordsPath == "" {
		var parsed []string
		var err error
		if passwordStdin {
			parsed, err = readBatchLines(os.Stdin, "passwords")
		} else {
			password, promptErr := readWebPassword(os.Stdin, diagnostic, false)
			if promptErr != nil {
				return errors.New("could not read shared password; use a terminal, --password-stdin or a one-line --passwords-file")
			}
			parsed, err = readBatchLines(strings.NewReader(password+"\n"), "passwords")
			password = ""
		}
		if err != nil || len(parsed) != 1 {
			return errors.New("shared password must be one valid line")
		}
		input.passwords = parsed
	}
	if count, err = input.validate(limit); err != nil {
		return err
	}
	plan["attempts"] = count
	// Establish the report destination only after local input succeeds so a
	// cancelled password prompt never leaves an empty O_EXCL file behind.
	destination := out
	var reportFile *os.File
	if reportPath != "" {
		file, err := os.OpenFile(reportPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("cannot create new report file; choose a nonexistent writable path")
		}
		reportFile = file
		defer func() {
			if e := file.Close(); e != nil {
				resultErr = errors.Join(resultErr, errors.New("report close failed"))
			}
		}()
		destination = file
	}
	plan["mode"] = "apply"
	plan["password_input_required"] = false
	plan["credentials_read"] = true
	encoder := json.NewEncoder(destination)
	csvOut := csv.NewWriter(destination)
	if format == "jsonl" {
		if err := encoder.Encode(plan); err != nil {
			return errors.New("cannot write batch plan")
		}
	} else {
		header := []string{"attempt", "user_line", "password_line", "username", "method", "web_version", "status", "http_status", "error_kind", "error_operation", "error_reason", "credentials_submitted", "login_confirmed", "application_ready", "authentication_not_required", "logout_attempted", "logout_confirmed", "client_closed", "cleanup_error", "duration_ms", "event", "worker"}
		if err := csvOut.Write(header); err != nil {
			return errors.New("cannot write report header")
		}
		csvOut.Flush()
		if csvOut.Error() != nil {
			return errors.New("cannot write report header")
		}
	}
	emit := func(r batchWebAttempt) error {
		if format == "jsonl" {
			return encoder.Encode(r)
		}
		err := csvOut.Write([]string{strconv.Itoa(r.Attempt), strconv.Itoa(r.UserLine), strconv.Itoa(r.PasswordLine),
			batchCSVName(r.Username), r.Method, r.WebVersion, r.Status, strconv.Itoa(r.HTTPStatus), r.ErrorKind, r.ErrorOperation,
			strconv.Itoa(r.ErrorReason), strconv.FormatBool(r.CredentialsSubmitted), strconv.FormatBool(r.LoginConfirmed),
			strconv.FormatBool(r.ApplicationReady), strconv.FormatBool(r.AuthenticationNotRequired),
			strconv.FormatBool(r.LogoutAttempted), strconv.FormatBool(r.LogoutConfirmed), strconv.FormatBool(r.ClientClosed),
			strconv.FormatBool(r.CleanupError), strconv.FormatInt(r.DurationMS, 10), r.Event, strconv.Itoa(r.Worker)})
		csvOut.Flush()
		return errors.Join(err, csvOut.Error())
	}
	summary, runErr := executeWebLoginBatch(ctx, cfg, auth, input, interval, emit, dial, workers)
	summaryOut := diagnostic
	if format == "jsonl" {
		summaryOut = destination
	}
	if err := json.NewEncoder(summaryOut).Encode(summary); err != nil {
		return errors.Join(runErr, errors.New("cannot write batch summary"))
	}
	if reportFile != nil {
		if err := reportFile.Sync(); err != nil {
			return errors.Join(runErr, errors.New("report sync failed"))
		}
	}
	return runErr
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"onec"
	"onec/internal/epfui"
	"path/filepath"
	"strconv"
	"time"
)

func runEPFUI(args []string, out, diagnostic io.Writer) error {
	flags, common := newCommandFlags("onec epf ui", out)
	options := addEPFFlags(flags, "methods")
	flags.BoolVar(&options.confirmOpen, "confirm-open", false, "explicitly accept this EPF's opening warning once; the platform may retain this decision")
	duration := flags.Duration("session-timeout", 20*time.Minute, "maximum UI session lifetime; closing a tab does not log out")
	port := flags.Int("port", 0, "local IPv4 loopback port; 0 selects a free port")
	language := flags.String("language", "ru", "form presentation language")
	interactive := flags.Bool("allow-edit", false, "enable scalar field edits and exported context functions when the form metadata matches the supported schema")
	if help, err := parseCommandFlags(flags, args); help || err != nil {
		return err
	}
	if *duration <= 0 || *duration > 8*time.Hour || *port < 0 || *port > 65535 {
		return cliUsage(errors.New("invalid UI duration or port"))
	}
	cfg, err := common.config(true)
	if err != nil {
		return err
	}
	if cfg.Timeout > 5*time.Minute || !validUILanguage(*language) {
		return cliUsage(errors.New("UI requires a timeout at most 5m and an ASCII language tag up to 32 characters"))
	}
	formOptions, _, err := options.validate("methods")
	if err != nil {
		return cliUsage(err)
	}
	if !common.apply {
		preview := common.preview("ui", cfg)
		preview["command_group"] = "epf"
		preview["epf"], preview["upload"], preview["form"] = options.path, options.upload, formOptions.Name
		preview["confirm_open"] = options.confirmOpen
		preview["listen"] = net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
		preview["duration"], preview["language"] = duration.String(), *language
		preview["form_preview_read_only"], preview["client_bsl_execution"] = !*interactive, false
		preview["interactive"] = *interactive
		preview["invocation_on_user_action_only"] = true
		return writePreview(out, preview)
	}
	securityCleanup, err := common.prepareSecurity(&cfg, diagnostic)
	if err != nil {
		return err
	}
	defer securityCleanup()
	credentials, err := common.credentials(cfg, diagnostic)
	if err != nil {
		return err
	}
	epf, err := readEPF(options.path)
	if err != nil {
		return err
	}
	signalCtx, stop := commandSignalContext()
	defer stop()
	lifetime, cancel := context.WithTimeout(signalCtx, *duration)
	defer cancel()
	initial, doneInitial := context.WithTimeout(lifetime, cfg.Timeout)
	client, err := onec.Dial(initial, cfg)
	if err != nil {
		doneInitial()
		return err
	}
	var form onec.Form
	var ui *epfui.Server
	opened := false
	finish := func(operationErr error) error {
		cancel()
		var formErr error
		if opened {
			cleanupCtx, done := context.WithTimeout(context.Background(), 10*time.Second)
			formErr = client.CloseForm(cleanupCtx, form)
			done()
		}
		closeErr := client.Close()
		report := map[string]any{"mode": "apply", "command_group": "epf", "operation": "ui", "success": operationErr == nil && formErr == nil && closeErr == nil, "form_opened": opened, "form_close_confirmed": opened && formErr == nil, "stats": client.Stats()}
		var uiErr error
		if ui != nil {
			stats := ui.Stats()
			report["ui"] = stats
			report["lifecycle_success"] = operationErr == nil && formErr == nil && closeErr == nil
			report["success"] = operationErr == nil && formErr == nil && closeErr == nil && stats.Unconfirmed == 0
			if stats.Unconfirmed > 0 {
				uiErr = errors.New("one or more UI calls failed or remained unconfirmed")
			}
		}
		writeErr := writeCommandReport(out, report)
		return errors.Join(operationErr, uiErr, formErr, closeErr, writeErr)
	}
	defer client.Close()
	if err := client.Login(initial, credentials); err != nil {
		doneInitial()
		return finish(err)
	}
	credentials = onec.Credentials{}
	upload := func() (onec.Processing, error) {
		if options.upload == "extmd" {
			return client.AttachProcessing(initial, epf, filepath.Base(options.path))
		}
		return client.UploadProcessing(initial, epf, filepath.Base(options.path))
	}
	processing, err := upload()
	var challenge *onec.ProcessingSecurityError
	if options.confirmOpen && errors.As(err, &challenge) {
		if err = client.ConfirmProcessingSecurity(initial, challenge); err == nil {
			processing, err = upload()
		}
	}
	if err != nil {
		doneInitial()
		return finish(err)
	}
	form, err = client.OpenFormWithOptions(initial, processing, formOptions)
	if err != nil {
		doneInitial()
		return finish(err)
	}
	opened = true
	var snapshot onec.FormSnapshot
	var contextState *onec.FormContextState
	if *interactive {
		state, prepareErr := client.PrepareFormContext(initial, form, onec.FormSnapshotOptions{Language: *language})
		err = prepareErr
		contextState, snapshot = &state, state.Snapshot
	} else {
		snapshot, err = client.SnapshotForm(initial, form, onec.FormSnapshotOptions{Language: *language})
	}
	if err != nil {
		doneInitial()
		return finish(err)
	}
	methods, err := client.FormMethods(initial, form)
	doneInitial()
	if err != nil {
		return finish(err)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return finish(err)
	}
	defer listener.Close()
	uiOptions := epfui.Options{Origin: "http://" + listener.Addr().String(), Model: epfui.Model{Snapshot: snapshot, Methods: methods, Context: contextState}, Timeout: cfg.Timeout, Call: func(ctx context.Context, name string, args ...onec.Value) (onec.Value, error) {
		return client.CallNoContext(ctx, form, name, args...)
	}}
	if *interactive {
		uiOptions.CallContext = func(ctx context.Context, name string, revision uint64, changes []onec.FormParameter, args ...onec.Value) (onec.FormContextResult, error) {
			return client.CallWithContext(ctx, form, name, revision, changes, args...)
		}
	}
	ui, err = epfui.New(uiOptions)
	if err != nil {
		return finish(err)
	}
	server := &http.Server{Handler: ui, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: cfg.Timeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return lifetime }}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	if _, err := fmt.Fprintf(diagnostic, "EPF UI: %s\nSession lifetime: %s. Use the \"Close session\" button or Ctrl+C; closing the browser tab alone does not log out.\n", ui.URL(), *duration); err != nil {
		cancel()
		_ = server.Close()
		return finish(err)
	}
	var operationErr error
	select {
	case <-ui.Done():
	case <-lifetime.Done():
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			operationErr = err
		}
	}
	cancel()
	shutdownCtx, doneShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	shutdownErr := server.Shutdown(shutdownCtx)
	if shutdownErr != nil {
		_ = server.Close()
	}
	drainErr := ui.Close(shutdownCtx)
	doneShutdown()
	return finish(errors.Join(operationErr, shutdownErr, drainErr))
}

func validUILanguage(language string) bool {
	if len(language) > 32 {
		return false
	}
	for _, ch := range language {
		if ch != '-' && ch != '_' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') {
			return false
		}
	}
	return true
}

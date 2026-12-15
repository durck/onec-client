package main

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestWizardPreviewCancelAndExplicitExecution(t *testing.T) {
	for _, end := range []string{"0\n", "\n", "q\n", "", "1\n"} {
		var out, diagnostic bytes.Buffer
		var calls [][]string
		err := wizardWith(strings.NewReader("2\n1\n\ndemo\n2\n1\nfixture-user\n\n"+end), &out, &diagnostic, func(args []string, _, _ io.Writer) error {
			calls = append(calls, append([]string(nil), args...))
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if end == "1\n" {
			want = 2
		}
		if len(calls) != want {
			t.Fatal(calls)
		}
		if strings.Contains(strings.Join(calls[0], " "), "--execute") {
			t.Fatal("preview executed")
		}
		if want == 2 && calls[1][len(calls[1])-1] != "--execute" {
			t.Fatal("confirmed operation did not execute")
		}
	}
}

func TestWizardBuildsProcessingCommandWithoutTrustOrPasswordFlags(t *testing.T) {
	var out bytes.Buffer
	args, err := wizardArguments(wizardPrompt{strings.NewReader("2\n\ndemo\n2\n4\nTester\nC:\\my files\\sample.epf\n\nEcho\n[\"hello\"]\n\n"), &out}, wizardActions[8])
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(args, []string{"epf", "run", "--manager", "127.0.0.1:1541", "--database", "demo", "--auth", "v3", "--user", "Tester", "--file", `C:\my files\sample.epf`, "--method", "Echo", "--args-json", `["hello"]`}) {
		t.Fatal(args)
	}
	for _, arg := range args {
		if arg == "--confirm-open" || arg == "--password" || arg == "--execute" {
			t.Fatal("implicit trust/secret/execution", args)
		}
	}
}

func TestWizardBackNavigationAndSingleLetterTextInput(t *testing.T) {
	// Single-letter "q" in a text field must be accepted as a literal value, not cancel.
	value, err := (wizardPrompt{strings.NewReader("q\n"), io.Discard}).line("Infobase name", "", true)
	if err != nil || value != "q" {
		t.Fatalf("literal q rejected: %q %v", value, err)
	}
	if _, err := (wizardPrompt{strings.NewReader(":quit\n"), io.Discard}).line("Infobase name", "", true); !errors.Is(err, errWizardCancel) {
		t.Fatalf("text field did not cancel: %v", err)
	}
	// ":back" returns errWizardBack and sends user back to Step 1.
	var out, diag bytes.Buffer
	calls := 0
	err = wizardWith(strings.NewReader("1\n1\n:back\n4\n\n\n0\n"), &out, &diag, func(args []string, _, _ io.Writer) error {
		calls++
		if !reflect.DeepEqual(args, []string{"infobases", "--worker", "127.0.0.1:1560"}) {
			t.Fatalf("unexpected args after :back: %v", args)
		}
		return nil
	})
	if err != nil || calls != 1 {
		t.Fatalf(":back failed: calls=%d err=%v", calls, err)
	}
}

func TestWizardRejectsPrivateURLBeforePrintingCommand(t *testing.T) {
	for _, action := range []string{"web enum", "web login"} {
		t.Run(action, func(t *testing.T) {
			choice := 0
			for i, task := range wizardActions {
				if strings.Join(task.command, " ") == action {
					choice = i + 1
				}
			}
			for _, target := range []string{
				"https://REDACTION_MARKER@example.invalid/demo/",
				"https://example.invalid/demo/?query=REDACTION_MARKER",
				"https://example.invalid/demo/#REDACTION_MARKER",
			} {
				input := strconv.Itoa(choice) + "\n" + target + "\n"
				if action == "web login" {
					input += "tester\n1\n"
				}
				var out, diag bytes.Buffer
				err := wizardWith(strings.NewReader(input+"0\n"), &out, &diag, run)
				if err != nil || !strings.Contains(diag.String(), "without credentials, query or fragment") {
					t.Fatalf("expected offline URL rejection: %v", err)
				}
				if strings.Contains(out.String()+diag.String(), "REDACTION_MARKER") || strings.Contains(diag.String(), "Reusable command:") {
					t.Fatal("wizard printed a rejected URL or command")
				}
			}
		})
	}
}

func TestWizardDoesNotPrefetchPasswordOrExecuteInvalidPlan(t *testing.T) {
	input := strings.NewReader("line\npassword\n")
	if line, err := (wizardPrompt{input, io.Discard}).line("input", "", true); err != nil || line != "line" {
		t.Fatal(line, err)
	}
	remaining, _ := io.ReadAll(input)
	if string(remaining) != "password\n" {
		t.Fatal("wizard consumed type-ahead password")
	}
	count := 0
	err := wizardWith(strings.NewReader("2\n1\n\ndemo\n2\n1\nfixture-user\n\n0\n"), io.Discard, io.Discard, func([]string, io.Writer, io.Writer) error { count++; return errors.New("invalid config") })
	if err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestWizardRejectsControlSequencesAndQuotesShellArguments(t *testing.T) {
	value, err := (wizardPrompt{strings.NewReader("\x1b[31m\nvalid\n"), io.Discard}).line("input", "", true)
	if err != nil || value != "valid" {
		t.Fatal(value, err)
	}
	command := wizardCommand([]string{"login", "--database", "x'; Write-Output evil; '", "--user", "$(whoami)"}, "windows")
	if command != `onec login --database 'x''; Write-Output evil; ''' --user '$(whoami)'` {
		t.Fatal(command)
	}
}

func TestWizardExecutionEOFIsNotCancellation(t *testing.T) {
	called := 0
	err := wizardWith(strings.NewReader("2\n1\n\ndemo\n2\n1\nfixture-user\n\n1\n"), io.Discard, io.Discard, func([]string, io.Writer, io.Writer) error {
		called++
		if called == 2 {
			return io.EOF
		}
		return nil
	})
	if !errors.Is(err, io.EOF) || called != 2 {
		t.Fatal("execution error was swallowed", called, err)
	}
}

func TestEveryWizardActionProducesAValidOfflinePreview(t *testing.T) {
	inputs := map[string]string{
		"checklist":      "1\naudit-host.example\n\n\n",
		"login":          "1\n\ndemo\n2\n1\nfixture-user\n\n",
		"users":          "1\n\ndemo\n\n",
		"infobases":      "\n\n",
		"ports check":    "\n\n\n",
		"ports scan":     "\n\n\n",
		"epf ui":         "1\n\ndemo\n2\n1\nfixture-user\nmissing.epf\n\n2\n\n",
		"epf methods":    "1\n\ndemo\n2\n1\nfixture-user\nmissing.epf\n\n\n",
		"epf run":        "1\n\ndemo\n2\n1\nTester\nmissing.epf\n\nEcho\n[\"hello\"]\n\n",
		"admin clusters": "\n\n",
		"admin sessions": "\n11111111-2222-3333-4444-555555555555\n\n",
		"web enum":       "https://example.invalid/demo/ru_RU/\n",
		"web login":      "https://example.invalid/demo/ru_RU/\ntester\n1\n",
	}
	for i, action := range wizardActions {
		t.Run(action.title, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			calls := 0
			err := wizardWith(strings.NewReader(strconv.Itoa(i+1)+"\n"+inputs[strings.Join(action.command, " ")]+"0\n"), &out, &diagnostic, func(args []string, out, diagnostic io.Writer) error {
				calls++
				for _, arg := range args {
					if arg == "--execute" {
						t.Fatal("preview attempted execution")
					}
				}
				return run(args, out, diagnostic)
			})
			if err != nil || calls != 1 || !strings.Contains(out.String(), `"mode":"preview"`) || !strings.Contains(out.String(), `"network_requests_sent":false`) {
				t.Fatal("invalid wizard preview", err, calls, out.String(), diagnostic.String())
			}
			if !strings.Contains(diagnostic.String(), "Reusable command:") || !strings.Contains(diagnostic.String(), "--execute") {
				t.Fatal("missing reusable command after valid preview")
			}
		})
	}
}

func TestWizardChecklistProxyAndSecretBoundary(t *testing.T) {
	var out bytes.Buffer
	action := wizardActions[0]
	args, err := wizardArguments(wizardPrompt{strings.NewReader("2\ntargets.txt\nnew-audit.json\nsocks5://127.0.0.1:1080\nPROXY_AUTH\n"), &out}, action)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"checklist", "--targets-file", "targets.txt", "--report-file", "new-audit.json", "--proxy", "socks5://127.0.0.1:1080", "--proxy-auth-env", "PROXY_AUTH"}
	if !reflect.DeepEqual(args, want) {
		t.Fatal(args)
	}
	out.Reset()
	_, err = wizardArguments(wizardPrompt{strings.NewReader("1\nserver.example\n\nsocks5://user:secret@127.0.0.1:1080\n"), &out}, action)
	if err == nil || strings.Contains(out.String()+err.Error(), "user:secret") {
		t.Fatal("proxy credentials were accepted or echoed")
	}
}

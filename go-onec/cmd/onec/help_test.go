package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalEPFUIPreviewAndLegacyAliasRemoval(t *testing.T) {
	modern := []string{"epf", "ui", "--manager", "192.0.2.1:1541", "--database", "example", "--file", "missing.epf", "--upload-mode", "extmd", "--allow-edit", "--session-timeout", "10m", "--execute=false"}
	var out, diagnostic bytes.Buffer
	if err := run(modern, &out, &diagnostic); err != nil {
		t.Fatal(err)
	}
	var preview map[string]any
	if err := json.Unmarshal(out.Bytes(), &preview); err != nil || preview["network_requests_sent"] != false {
		t.Fatal("preview must remain machine-readable and offline")
	}
	for _, legacy := range [][]string{
		{"login", "--server", "192.0.2.1:1541"},
		{"login", "--base", "example"},
		{"login", "--apply"},
		{"epf", "ui", "--epf", "missing.epf"},
		{"epf", "ui", "--upload", "extmd"},
		{"epf", "ui", "--interactive"},
		{"epf", "ui", "--duration", "10m"},
		{"web", "enum", "--url", "https://example.invalid/demo/", "--out", "r.json"},
	} {
		out.Reset()
		diagnostic.Reset()
		err := run(legacy, &out, &diagnostic)
		if err == nil || commandExitCode(err) != 2 || out.Len() != 0 {
			t.Fatalf("legacy flag was accepted: %v err=%v", legacy, err)
		}
	}
}

func TestDeadFlagsAbsentFromScopedCommands(t *testing.T) {
	for _, tc := range []struct {
		command []string
		absent  []string
		present []string
	}{
		{[]string{"users"}, []string{"--auth", "--user", "--password-stdin"}, []string{"--manager", "--worker", "--database", "--transport"}},
		{[]string{"settings"}, []string{"--auth", "--user", "--password-stdin"}, []string{"--manager", "--worker", "--database", "--transport"}},
		{[]string{"auth-check"}, []string{"--manager", "--auth", "--ticket-file", "--ntlm"}, []string{"--worker", "--methods", "--report-file"}},
		{[]string{"login-batch"}, []string{"--user", "--ticket-file", "--ntlm"}, []string{"--auth", "--mode", "--users-file", "--password-stdin"}},
		{[]string{"web", "login-batch"}, []string{"--user", "--ticket-file"}, []string{"--url", "--mode", "--users-file", "--users-source", "--passwords-file", "--password-stdin", "--auth", "--workers"}},
		{[]string{"web", "enum"}, []string{"--out"}, []string{"--url", "--assets", "--insecure", "--report-file"}},
		{[]string{"web", "login"}, nil, []string{"--url", "--insecure", "--allow-http", "--user"}},
		{[]string{"ports", "scan"}, nil, []string{"--host", "--ports", "--roles", "--local-process"}},
	} {
		var out, diagnostic bytes.Buffer
		if err := run(append([]string{"--verbose", "help"}, tc.command...), &out, &diagnostic); err != nil {
			t.Fatalf("%v: %v", tc.command, err)
		}
		help := out.String()
		for _, flag := range tc.absent {
			if strings.Contains(help, "  "+flag+" ") || strings.Contains(help, "  "+flag+"\n") {
				t.Errorf("%v help should not expose dead flag %s", tc.command, flag)
			}
		}
		for _, flag := range tc.present {
			if !strings.Contains(help, "  "+flag+" ") && !strings.Contains(help, "  "+flag+"\n") {
				t.Errorf("%v help missing expected flag %s", tc.command, flag)
			}
		}
	}
}

func TestHelpTopicAndGroupedFlags(t *testing.T) {
	var out, diagnostic bytes.Buffer
	if err := run([]string{"--verbose", "help", "epf", "ui"}, &out, &diagnostic); err != nil {
		t.Fatal(err)
	}
	help := out.String()
	last := -1
	for _, heading := range []string{"Processing", "Connection", "Authentication", "Windows credentials", "Session", "Execution"} {
		i := strings.Index(help, heading+"\n")
		if i <= last {
			t.Fatalf("missing or unordered group %q in %s", heading, help)
		}
		last = i
	}
	for _, want := range []string{"--file", "--database", "--allow-edit", "--execute", "--session-timeout", "--confirm-open", "20m0s"} {
		if !strings.Contains(help, want) {
			t.Errorf("help missing %s", want)
		}
	}
	if strings.Contains(help, "\x1b[") {
		t.Fatal("redirected help must not contain ANSI escapes")
	}
}

func TestAllHelpRemainsOffline(t *testing.T) {
	for _, command := range []string{"login", "users", "settings", "login-batch", "auth-check", "epf ui", "epf run", "epf methods", "epf modules", "epf lifecycle", "admin clusters", "admin set", "infobases", "web enum", "web login", "web login-batch", "web basic-check", "ports scan", "ports check", "inspect"} {
		t.Run(command, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			if err := run(append(strings.Fields(command), "--help"), &out, &diagnostic); err != nil {
				t.Fatal(err)
			}
			help := out.String()
			if !strings.Contains(help, "Usage: onec "+command) || !strings.Contains(help, "--help") {
				t.Fatalf("incomplete help: %s", help)
			}
			if diagnostic.Len() != 0 {
				t.Fatalf("help leaked to stderr: %s", diagnostic.String())
			}
		})
	}
}

func TestHelpRejectsOperationFlags(t *testing.T) {
	var out, diagnostic bytes.Buffer
	if err := run([]string{"help", "epf", "lifecycle", "--elements"}, &out, &diagnostic); err == nil || out.Len() != 0 {
		t.Fatal("help topic accepted operation flags")
	}
}

func TestEveryCommandHelpIsOfflineAndComplete(t *testing.T) {
	for group, commands := range commandTree {
		if group == "completion" {
			continue
		}
		for _, name := range commands {
			if name == "help" || name == "completion" {
				continue
			}
			command := strings.Fields(strings.TrimSpace(group + " " + name))
			for _, verbose := range []bool{false, true} {
				args := []string{"help"}
				if verbose {
					args = []string{"--verbose", "help"}
				}
				var out, diagnostic bytes.Buffer
				if err := run(append(args, command...), &out, &diagnostic); err != nil {
					t.Fatal(command, err)
				}
				help := out.String()
				if !strings.Contains(help, "Usage: onec "+strings.Join(command, " ")) || strings.Contains(help, "\x1b[") {
					t.Fatalf("invalid help for %v: %s", command, help)
				}
			}
		}
	}
}

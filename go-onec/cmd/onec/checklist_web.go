package main

import (
	"context"
	"errors"
	"fmt"
	"onec/webauth"
	"onec/webprobe"
	"strings"
)

func usesWebTargets(targets []string) bool {
	for _, spec := range targets {
		if target, err := parseChecklistTarget(spec); err == nil && target.Web {
			return true
		}
	}
	return false
}

func setWebErrorStatus(row *checklistResult, err error) {
	var webErr *webauth.Error
	if errors.As(err, &webErr) {
		row.HTTPStatus = webErr.Status
	}
}

// A web target runs the anonymous publication inventory, reads the published
// user list and checks exactly one empty-password web-client login per unique
// name. It performs no HTTP Basic, second-factor, application or change call.
func (s *checklistRun) web(base checklistResult) {
	s.r.Summary.WebTargets++
	if s.d.webEnum == nil || s.d.webUsers == nil || s.d.webLogin == nil {
		s.record(base, "web_enum", "error", "Web checklist functions are unavailable in this build", false)
		return
	}
	cfg := webauth.Config{URL: base.Target, Timeout: s.o.Timeout, Insecure: s.o.WebInsecure, AllowHTTP: s.o.WebAllowHTTP}
	enumCtx, cancelEnum := context.WithTimeout(s.ctx, s.o.Timeout)
	report, enumErr := s.d.webEnum(enumCtx, webprobe.Config{URL: base.Target, Insecure: s.o.WebInsecure, Timeout: s.o.Timeout})
	cancelEnum()
	for _, finding := range report.Findings {
		detail := finding.Code + ": " + finding.Message
		if finding.Endpoint != "" {
			detail = finding.Code + " [" + finding.Endpoint + "]: " + finding.Message
		}
		s.record(base, "web_warning", "info", detail, false)
	}
	if enumErr != nil || !report.Complete {
		row := base
		row.Count = len(report.Results)
		s.record(row, "web_enum", "error", "Anonymous web inventory failed or was incomplete; web login checks were not attempted", false)
		s.record(base, "web_empty_password", "skipped", "Web inventory incomplete; empty-password checks did not run", false)
		return
	}
	row := base
	row.Count = len(report.Results)
	s.record(row, "web_enum", "info", fmt.Sprintf("Anonymous web inventory complete: %d request(s), %d warning(s)", len(report.Results), len(report.Findings)), false)

	usersCtx, cancelUsers := context.WithTimeout(s.ctx, s.o.Timeout)
	users, usersErr := s.d.webUsers(usersCtx, cfg)
	cancelUsers()
	if usersErr != nil {
		row = base
		setWebErrorStatus(&row, usersErr)
		s.record(row, "web_users", "error", "Anonymous web user-list request failed; empty-password checks did not run", false)
		return
	}
	row = base
	row.Count = len(users)
	s.record(row, "web_users", "info", "Anonymous web user list parsed; hidden users are outside coverage", false)
	if len(users) == 0 {
		s.record(base, "web_empty_password", "skipped", "No usernames returned; empty list does not establish password protection", false)
		return
	}
	seen := map[string]bool{}
	unique := make([]string, 0, len(users))
	for _, user := range users {
		key := strings.ToUpper(user)
		if !seen[key] {
			seen[key] = true
			unique = append(unique, user)
		}
	}
	s.r.Summary.Users += len(unique)
	for i, user := range unique {
		if s.stopped() {
			break
		}
		row = base
		row.User = user
		if !checklistUserName(user) {
			s.record(row, "web_empty_password", "skipped", "Unsupported username in user list", false)
			continue
		}
		if !s.attempt(row, "web_empty_password") {
			break
		}
		attemptCtx, cancelAttempt := context.WithTimeout(s.ctx, s.o.Timeout)
		res := s.d.webLogin(attemptCtx, cfg, webauth.Credentials{Username: user, Password: "", Method: string(s.o.Auth)})
		state, code, proceed := batchWebLoginStatus(res.Result, res.Err, s.ctx, attemptCtx)
		cancelAttempt()
		row.Attempted = res.Attempted
		row.HTTPStatus = code
		cleanup := res.CleanupErr != nil ||
			res.Attempted && res.Result.SessionPresent && (!res.LogoutAttempted || !res.LogoutConfirmed)
		switch state {
		case "accepted":
			s.record(row, "web_empty_password", "finding", "Empty-password web login succeeded", cleanup)
		case "password_change_required":
			s.record(row, "web_empty_password", "finding", "Empty-password web login accepted; application startup requires a password change", cleanup)
		case "not_accepted":
			s.record(row, "web_empty_password", "not_accepted", "Empty-password web login was refused; account password state is not established", cleanup)
		default:
			s.record(row, "web_empty_password", "error", state+"; remaining users in this web target were not attempted", cleanup)
			proceed = false
		}
		if !proceed || cleanup {
			if i+1 < len(unique) {
				remaining := row
				remaining.User = ""
				remaining.Attempted = false
				remaining.HTTPStatus = 0
				remaining.Count = len(unique) - i - 1
				s.record(remaining, "web_empty_password", "skipped", "Remaining usernames were not attempted after an operational, policy or cleanup failure", false)
			}
			break
		}
	}
}

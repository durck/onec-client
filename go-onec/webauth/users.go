package webauth

import (
	"context"
	"onec/webprobe"
	"strings"
)

// Users reads the publication's anonymous prelogin user list. It performs one
// GET on e1cib/users with Accept: text/plain, retains no cookies, and does not
// log in. The observed representation is a text/plain document with one account
// name per line, bounded by the native user-list limits. Names are returned only
// to the caller and are never added to an inventory report.
func Users(ctx context.Context, cfg Config) ([]string, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	c, err := newTransport(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	r, err := c.requestWithBase(ctx, c.base, "users", "GET", "e1cib/users", "", nil, false, "", "text/plain")
	if err != nil {
		return nil, err
	}
	defer clear(r.body)
	if r.status != 200 {
		return nil, statusError("users", r)
	}
	values := r.header.Values("Content-Type")
	if len(values) != 1 {
		return nil, &Error{Operation: "users", Kind: "missing_content_type"}
	}
	parts := strings.Split(strings.ToLower(values[0]), ";")
	if strings.TrimSpace(parts[0]) != "text/plain" {
		return nil, &Error{Operation: "users", Kind: "unexpected_content_type"}
	}
	for _, part := range parts[1:] {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(p, "charset=") && p != "charset=utf-8" && p != `charset="utf-8"` {
			return nil, &Error{Operation: "users", Kind: "unsupported_charset"}
		}
	}
	if len(r.body) > webprobe.MaxUserListBytes {
		return nil, &Error{Operation: "users", Kind: "user_list_too_large"}
	}
	names, err := webprobe.ParseUsers(r.body)
	if err != nil {
		return nil, &Error{Operation: "users", Kind: "invalid_user_list"}
	}
	return names, nil
}

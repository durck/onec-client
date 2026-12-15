package webprobe

import (
	"bytes"
	"errors"
	"unicode/utf8"
)

const (
	// MaxUserListBytes and MaxUserListNames mirror the native prelogin list
	// bounds: a 64 KiB text/plain document with at most 1000 names.
	MaxUserListBytes = 64 << 10
	MaxUserListNames = 1000
	MaxUserNameRunes = 256
)

// ParseUsers decodes the observed text/plain user list: one account name per
// line, CRLF or LF, names may contain spaces. Blank lines carry no name. Control
// characters are rejected, and leading/trailing spaces are preserved so callers
// can decide whether such a name is usable. Names are returned only to the
// caller; inventory reports retain the count, not the names.
func ParseUsers(body []byte) ([]string, error) {
	body = bytes.TrimPrefix(body, []byte{0xef, 0xbb, 0xbf})
	if len(body) > MaxUserListBytes {
		return nil, errors.New("user-list response exceeds 64 KiB")
	}
	if !utf8.Valid(body) {
		return nil, errors.New("user-list is not valid UTF-8")
	}
	names := []string{}
	for _, raw := range bytes.Split(body, []byte("\n")) {
		line := bytes.TrimSuffix(raw, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		if utf8.RuneCount(line) > MaxUserNameRunes {
			return nil, errors.New("user-list name exceeds 256 characters")
		}
		for _, r := range string(line) {
			if r < 32 || r == 127 {
				return nil, errors.New("user-list contains control characters")
			}
		}
		names = append(names, string(line))
		if len(names) > MaxUserListNames {
			return nil, errors.New("user-list exceeds 1000 names")
		}
	}
	return names, nil
}

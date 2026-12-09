package main

import (
	"fmt"
	"strconv"
	"strings"
)

// semver is a parsed semantic version. Go module versions carry a "v" prefix,
// pseudo-versions are pre-releases of the version they follow, and
// "+incompatible" is build metadata; OSV records for Go write versions
// without the "v".
type semver struct {
	major, minor, patch uint64
	pre                 []string
}

// parseSemver parses "[v]MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]". Build
// metadata is dropped because it does not take part in precedence.
func parseSemver(s string) (semver, error) {
	original := s
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v semver
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("%q is not a semantic version", original)
	}
	for i, p := range parts {
		n, err := parseNumeric(p)
		if err != nil {
			return v, fmt.Errorf("%q is not a semantic version", original)
		}
		*[]*uint64{&v.major, &v.minor, &v.patch}[i] = n
	}
	if hasPre {
		v.pre = strings.Split(pre, ".")
		for _, id := range v.pre {
			if id == "" {
				return v, fmt.Errorf("%q is not a semantic version", original)
			}
			if isNumeric(id) {
				if _, err := parseNumeric(id); err != nil {
					return v, fmt.Errorf("%q is not a semantic version", original)
				}
			}
		}
	}
	return v, nil
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseNumeric parses a version number without a sign or leading zero.
func parseNumeric(s string) (uint64, error) {
	if !isNumeric(s) || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("%q is not a number", s)
	}
	return strconv.ParseUint(s, 10, 64)
}

// compare orders two versions by semantic versioning precedence: a version
// with a pre-release sorts below the same version without one.
func (v semver) compare(w semver) int {
	for _, pair := range [][2]uint64{{v.major, w.major}, {v.minor, w.minor}, {v.patch, w.patch}} {
		if pair[0] != pair[1] {
			if pair[0] < pair[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(v.pre) == 0 && len(w.pre) == 0:
		return 0
	case len(v.pre) == 0:
		return 1
	case len(w.pre) == 0:
		return -1
	}
	for i := 0; i < len(v.pre) && i < len(w.pre); i++ {
		if c := comparePre(v.pre[i], w.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(v.pre) < len(w.pre):
		return -1
	case len(v.pre) > len(w.pre):
		return 1
	}
	return 0
}

// comparePre orders two pre-release identifiers: numbers numerically and
// below text, text by bytes.
func comparePre(a, b string) int {
	an, bn := isNumeric(a), isNumeric(b)
	switch {
	case an && bn:
		x, _ := strconv.ParseUint(a, 10, 64)
		y, _ := strconv.ParseUint(b, 10, 64)
		if x < y {
			return -1
		} else if x > y {
			return 1
		}
		return 0
	case an:
		return -1
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

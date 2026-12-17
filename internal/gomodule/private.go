package gomodule

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

const (
	wildcards   = `*?[`
	anySegments = "**"
)

// ErrBadPattern wraps every problem of a pattern for private modules.
var ErrBadPattern = errors.New("bad module pattern")

// patternText is what a module path and a pattern for it can consist of.
var patternText = regexp.MustCompile(`^[-A-Za-z0-9._~*?\[\]^\\]+$`)

// ValidatePattern reports whether a pattern can match the path of a module on
// the internet. Patterns work as in GOPRIVATE: each matches a prefix of the
// path, and a wildcard stays within one segment.
func ValidatePattern(pattern string) error {
	refuse := func(why string) error { return fmt.Errorf("%w: %q %s", ErrBadPattern, pattern, why) }
	segments := strings.Split(strings.TrimSuffix(pattern, "/"), "/")
	for index, segment := range segments {
		switch _, err := path.Match(segment, ""); {
		case err != nil:
			return refuse("is malformed")
		case segment == "." || segment == ".." || !patternText.MatchString(segment):
			return refuse("can never match: a segment is empty or has a character that module paths do not have")
		case strings.Contains(segment, anySegments) && (segment != anySegments || index != len(segments)-1):
			return refuse("has ** before its end, which matches only one segment here")
		}
	}
	if !strings.ContainsAny(segments[0], wildcards) && !strings.Contains(segments[0], ".") {
		return refuse("can never match: it does not begin with a host")
	}
	return nil
}

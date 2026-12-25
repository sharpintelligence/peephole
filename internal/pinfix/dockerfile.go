// Package pinfix finds checksums that an update left behind and works out the
// ones that belong to the new version, from the checksum file its publisher
// released with it. It never guesses: a file that changed in any other way, a
// download it cannot place, or a sum that two sources do not agree on means no
// fix.
package pinfix

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	lineBreak  = "\n"
	maxMoved   = 25
	maxAddress = 4096
)

var (
	argLine      = regexp.MustCompile(`^ARG ([A-Za-z_][A-Za-z0-9_]*)=(\S+)$`)
	checksumLine = regexp.MustCompile(`^ADD (?:--[a-z-]+(?:=\S+)? )*--checksum=sha256:([0-9a-f]{64}) (?:--[a-z-]+(?:=\S+)? )*(https://\S+) \S+$`)
	reference    = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

	// ErrUnplaced means that a download address names a variable the file gives no single value.
	ErrUnplaced = errors.New("the download address cannot be worked out")
)

// Pin is one checksum next to a download. Line counts from 1. URL is the
// address with the new versions, Previous the one with the old versions.
type Pin struct {
	Line     int
	Sum      string
	URL      string
	Previous string
}

// Stale is a version the update moved and the checksums that stayed with it.
type Stale struct {
	Path     string
	Variable string
	From     string
	To       string
	Pins     []Pin
}

// Dockerfile reports whether a file is read as a Dockerfile.
func Dockerfile(name string) bool {
	base := path.Base(name)
	return base == "Dockerfile" || base == "Containerfile" || strings.HasPrefix(base, "Dockerfile.") || strings.HasSuffix(base, ".Dockerfile")
}

// Find compares a Dockerfile before and after an update. Only a file in which
// nothing but the values of ARG lines changed qualifies. For each such
// argument, every ADD line with a SHA-256 whose address names it is stale,
// because it did not change with the version. An argument that changed on
// several lines is one version. More than 25 moved arguments, or an address
// longer than 4096 bytes, is an error.
func Find(name string, before, after []byte) ([]Stale, error) {
	old, current := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
	if len(old) != len(current) || bytes.Equal(before, after) {
		return nil, nil
	}
	var moved []Stale
	position := map[string]int{}
	for index := range current {
		if old[index] == current[index] {
			continue
		}
		was, is := argLine.FindStringSubmatch(old[index]), argLine.FindStringSubmatch(current[index])
		if was == nil || is == nil || was[1] != is[1] {
			return nil, nil
		}
		if _, seen := position[is[1]]; seen {
			continue
		}
		position[is[1]] = len(moved)
		moved = append(moved, Stale{Path: name, Variable: is[1], From: was[2], To: is[2]})
	}
	if len(moved) > maxMoved {
		return nil, tooManyMoved(name)
	}
	oldValues, err := defaults(old)
	if err != nil {
		return nil, err
	}
	newValues, err := defaults(current)
	if err != nil {
		return nil, err
	}
	for index, line := range current {
		match := checksumLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		named := movedIn(match[2], position)
		if len(named) == 0 {
			continue
		}
		address, err := expand(match[2], newValues)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", name, index+1, err)
		}
		previous, err := expand(match[2], oldValues)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", name, index+1, err)
		}
		for _, at := range named {
			moved[at].Pins = append(moved[at].Pins, Pin{Line: index + 1, Sum: match[1], URL: address, Previous: previous})
		}
	}
	var found []Stale
	for _, stale := range moved {
		if len(stale.Pins) > 0 {
			found = append(found, stale)
		}
	}
	return found, nil
}

func tooManyMoved(name string) error {
	return fmt.Errorf("%s: %w: more than %d versions moved", name, ErrUnplaced, maxMoved)
}

func defaults(lines []string) (map[string]string, error) {
	values := map[string]string{}
	for _, line := range lines {
		match := argLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		if known, seen := values[match[1]]; seen && known != match[2] {
			return nil, fmt.Errorf("%w: %s has two values", ErrUnplaced, match[1])
		}
		values[match[1]] = match[2]
	}
	return values, nil
}

func movedIn(address string, position map[string]int) []int {
	var found []int
	for _, match := range reference.FindAllStringSubmatch(address, -1) {
		if at, moved := position[match[1]+match[2]]; moved && !slices.Contains(found, at) {
			found = append(found, at)
		}
	}
	return found
}

func expand(address string, values map[string]string) (string, error) {
	var missing string
	size := len(address)
	expanded := reference.ReplaceAllStringFunc(address, func(found string) string {
		match := reference.FindStringSubmatch(found)
		name := match[1] + match[2]
		value, known := values[name]
		if !known {
			missing = name
		}
		if size += len(value); size > maxAddress {
			return ""
		}
		return value
	})
	if missing != "" {
		return "", fmt.Errorf("%w: %s has no value", ErrUnplaced, missing)
	}
	if size > maxAddress {
		return "", errTooLong()
	}
	return expanded, nil
}

func errTooLong() error {
	return fmt.Errorf("%w: the address is longer than %d bytes", ErrUnplaced, maxAddress)
}

// Rewrite replaces the SHA-256 on each numbered line with the one given for
// it, and changes nothing else. Every numbered line must be an ADD line with a
// SHA-256.
func Rewrite(content []byte, sums map[int]string) ([]byte, error) {
	lines := strings.Split(string(content), lineBreak)
	for number, sum := range sums {
		if number < 1 || number > len(lines) {
			return nil, fmt.Errorf("line %d does not exist", number)
		}
		match := checksumLine.FindStringSubmatchIndex(lines[number-1])
		if match == nil || !sha256Hex.MatchString(sum) {
			return nil, fmt.Errorf("line %d holds no checksum to replace with %q", number, sum)
		}
		line := lines[number-1]
		lines[number-1] = line[:match[2]] + sum + line[match[3]:]
	}
	return []byte(strings.Join(lines, lineBreak)), nil
}

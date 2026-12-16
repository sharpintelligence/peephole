// Package strictyaml decodes configuration files that must not contain anything unexpected.
package strictyaml

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	maxFileBytes = 1 << 20
	daySuffix    = "d"
	hoursPerDay  = 24
)

// Decode reads exactly one YAML document into target and refuses unknown or repeated fields.
func Decode(data []byte, target any) error {
	if len(data) > maxFileBytes {
		return fmt.Errorf("file is larger than %d bytes", maxFileBytes)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(target); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("file is empty")
		}
		return err
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("only one YAML document is allowed")
	}
	return nil
}

// Duration is a time.Duration written as "36h" or, in whole days, as "7d".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	parsed, err := parseDuration(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	*d = Duration(parsed)
	return nil
}

func parseDuration(text string) (time.Duration, error) {
	if days, found := strings.CutSuffix(text, daySuffix); found {
		count, err := strconv.ParseUint(days, 10, 16)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", text)
		}
		return time.Duration(count) * hoursPerDay * time.Hour, nil
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", text)
	}
	return parsed, nil
}

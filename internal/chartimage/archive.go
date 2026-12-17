package chartimage

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	chartFile       = "Chart.yaml"
	valuesFile      = "values.yaml"
	maxUnpacked     = 64 << 20
	maxChartEntries = 10_000
)

var errUnreadable = errors.New("the packaged chart cannot be read")

// Read takes the versions and the default values out of a packaged chart. No
// other file is read. The charts inside it have values of their own. A file
// counts by what is read of it, so a sparse one counts in full.
func Read(archive []byte) (Chart, error) {
	unpacked, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return Chart{}, fmt.Errorf("%w: %w", errUnreadable, err)
	}
	files := map[string][]byte{}
	reader := tar.NewReader(io.LimitReader(unpacked, maxUnpacked))
	for range maxChartEntries {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return describe(files)
		}
		if err != nil {
			return Chart{}, fmt.Errorf("%w: %w", errUnreadable, err)
		}
		_, name, _ := strings.Cut(header.Name, "/")
		if header.Typeflag != tar.TypeReg || name != chartFile && name != valuesFile {
			continue
		}
		if _, twice := files[name]; twice {
			return Chart{}, fmt.Errorf("%w: it has %s twice", errUnreadable, name)
		}
		content, err := io.ReadAll(io.LimitReader(reader, maxFileBytes+1))
		if err != nil {
			return Chart{}, fmt.Errorf("%w: %w", errUnreadable, err)
		}
		if len(content) > maxFileBytes {
			return Chart{}, fmt.Errorf("%w: %s: %w", errUnreadable, name, errTooLarge)
		}
		files[name] = content
	}
	return Chart{}, fmt.Errorf("%w: it has too many files", errUnreadable)
}

func describe(files map[string][]byte) (Chart, error) {
	var about struct {
		Version    string `yaml:"version"`
		AppVersion string `yaml:"appVersion"`
	}
	if err := yaml.Unmarshal(files[chartFile], &about); err != nil || about.Version == "" {
		return Chart{}, fmt.Errorf("%w: %s names no version", errUnreadable, chartFile)
	}
	if max(len(about.Version), len(about.AppVersion)) > maxVersion {
		return Chart{}, fmt.Errorf("%w: a version in %s has more than %d characters", errUnreadable, chartFile, maxVersion)
	}
	return Chart{Version: about.Version, AppVersion: about.AppVersion, Values: files[valuesFile]}, nil
}

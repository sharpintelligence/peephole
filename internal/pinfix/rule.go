package pinfix

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
)

const versionPlaceholder = "{version}"

var keyPath = regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$`)

// ErrRule means that a configured pin rule cannot be used.
var ErrRule = errors.New("invalid pin rule")

// Rule pairs a version in one YAML file with the checksums that belong to it,
// for a file in which peephole cannot find the pairing by itself, such as the
// env block of a workflow. Version and each key of Checksums are paths of
// mapping keys from the top of the file, joined with dots. Each checksum's
// value is the address of its download, in which {version} is the only
// variable: a file of a GitHub release, or a file on another host, which
// Resolver.Hosts must then name.
type Rule struct {
	File      string            `yaml:"file"`
	Version   string            `yaml:"version"`
	Checksums map[string]string `yaml:"checksums"`
}

// Validate refuses a rule that does not name one YAML file, one version and
// at least one checksum with the address of a download.
func (r Rule) Validate() error {
	clean := path.Clean(r.File)
	switch {
	case r.File == "" || clean != r.File || path.IsAbs(clean) || strings.HasPrefix(clean, "../") || clean == "..":
		return fmt.Errorf("%w: file %q must be a path inside the repository", ErrRule, r.File)
	case !change.IsYAML(r.File):
		return fmt.Errorf("%w: file %q must be a YAML file, with a name that ends in .yml or .yaml", ErrRule, r.File)
	case !keyPath.MatchString(r.Version):
		return fmt.Errorf("%w: version %q must be keys joined with dots", ErrRule, r.Version)
	case len(r.Checksums) == 0:
		return fmt.Errorf("%w: %s needs checksums", ErrRule, r.File)
	}
	for key, template := range r.Checksums {
		if !keyPath.MatchString(key) || key == r.Version {
			return fmt.Errorf("%w: checksum %q must be keys joined with dots, other than the version", ErrRule, key)
		}
		if _, err := fillTemplate(template, "0"); err != nil {
			return err
		}
	}
	return nil
}

func fillTemplate(template, version string) (string, error) {
	if !strings.Contains(template, versionPlaceholder) {
		return "", fmt.Errorf("%w: %q does not name {version}", ErrRule, template)
	}
	if rest := strings.ReplaceAll(template, versionPlaceholder, ""); strings.ContainsAny(rest, "{}$") {
		return "", fmt.Errorf("%w: %q has a variable other than {version}", ErrRule, template)
	}
	address := strings.ReplaceAll(template, versionPlaceholder, version)
	if _, err := ParseDownload(address); err != nil {
		if host, _, hosted := ParseHosted(address); hosted != nil || !strings.HasPrefix(template, "https://"+host+"/") {
			return "", fmt.Errorf("%w: %w", ErrRule, err)
		}
	}
	return address, nil
}

// Hosts lists the hosts other than GitHub that the addresses of a valid rule
// name, in order.
func (r Rule) Hosts() []string {
	var hosts []string
	for _, template := range r.Checksums {
		if host, _, err := ParseHosted(strings.ReplaceAll(template, versionPlaceholder, "0")); err == nil {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

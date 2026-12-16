// Package anchore scans images with Syft, which lists the packages in an
// image, and Grype, which looks them up in a vulnerability database. Both run
// as child processes of the scan worker.
package anchore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
)

const (
	maxOutputBytes    = 512 << 20
	maxDiagnostics    = 2 << 10
	killDelay         = 5 * time.Second
	fileMode          = 0o600
	inventoryFile     = "inventory.json"
	matchesFile       = "matches.json"
	probeFile         = "probe.json"
	probeMatchesFile  = "probe-matches.json"
	probeVersion      = "0"
	distroNamespace   = ":distro:"
	distroAlertPrefix = "distro-"
	webScheme         = "https://"
)

var (
	systemPackages = []string{"alpm", "apk", "deb", "portage", "rpm"}

	// probeNames are packages so common and so often vulnerable that any
	// maintained data about a distribution has entries for one of them.
	probeNames = []string{"curl", "expat", "glibc", "openssl"}

	// spellings lists the kinds of package whose name can be written in several ways.
	spellings = map[string]facts.Datasource{"python": facts.PyPI, "rust-crate": facts.Crates}

	severities = map[string]facts.Severity{
		"critical": facts.Critical, "high": facts.High, "medium": facts.Moderate, "low": facts.Low, "negligible": facts.Low,
	}
)

// Scanner runs Syft and Grype.
type Scanner struct {
	Syft     string
	Grype    string
	Versions string
	// DatabaseDirectory keeps Grype's database between scans.
	DatabaseDirectory string
}

// New finds out the versions of both tools.
func New(ctx context.Context, syft, grype, databaseDirectory string) (*Scanner, error) {
	scanner := &Scanner{Syft: syft, Grype: grype, DatabaseDirectory: databaseDirectory}
	var names []string
	for _, tool := range []struct{ name, path string }{{"syft", syft}, {"grype", grype}} {
		output, err := scanner.run(ctx, databaseDirectory, tool.path, "version", "--output", "json")
		if err != nil {
			return nil, err
		}
		var described struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(output, &described); err != nil || described.Version == "" {
			return nil, fmt.Errorf("%s does not say its version", tool.name)
		}
		names = append(names, tool.name+" "+described.Version)
	}
	scanner.Versions = strings.Join(names, ", ")
	return scanner, nil
}

// Name implements imagescan.Scanner.
func (s *Scanner) Name() string {
	return s.Versions
}

// Prepare implements imagescan.Scanner. A failed update is no problem as long as the database is recent enough.
func (s *Scanner) Prepare(ctx context.Context, notBefore time.Time) (time.Time, error) {
	_, updateErr := s.run(ctx, s.DatabaseDirectory, s.Grype, "db", "update", "--quiet")
	output, err := s.run(ctx, s.DatabaseDirectory, s.Grype, "db", "status", "--output", "json")
	if err != nil {
		return time.Time{}, errors.Join(imagescan.ErrDatabaseOutdated, updateErr, err)
	}
	var status struct {
		Built time.Time `json:"built"`
		Valid bool      `json:"valid"`
	}
	if err := json.Unmarshal(output, &status); err != nil || !status.Valid || status.Built.Before(notBefore) {
		return time.Time{}, errors.Join(imagescan.ErrDatabaseOutdated, updateErr, err)
	}
	return status.Built, nil
}

type inventory struct {
	content   map[string]json.RawMessage
	artifacts []map[string]any
}

// Scan implements imagescan.Scanner.
func (s *Scanner) Scan(ctx context.Context, layout, scratch string) ([]advisory.Finding, error) {
	inventoryPath := filepath.Join(scratch, inventoryFile)
	if _, err := s.run(ctx, scratch, s.Syft, "scan", "oci-dir:"+layout, "--quiet", "--output", "syft-json="+inventoryPath); err != nil {
		return nil, err
	}
	var packages inventory
	if err := readJSON(inventoryPath, &packages.content); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(packages.content["artifacts"], &packages.artifacts); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	if len(packages.artifacts) == 0 {
		return nil, imagescan.ErrUnknownFormat
	}
	matched, err := s.match(ctx, scratch, inventoryPath, matchesFile)
	if err != nil {
		return nil, err
	}
	if err := s.checkDistribution(ctx, scratch, packages, matched); err != nil {
		return nil, err
	}
	return matched.findings()
}

type matches struct {
	Matches *[]match `json:"matches"`
	Distro  struct {
		Name string `json:"name"`
	} `json:"distro"`
	AlertsByPackage []struct {
		Alerts []struct {
			Type string `json:"type"`
		} `json:"alerts"`
	} `json:"alertsByPackage"`
}

type match struct {
	Vulnerability vulnerability   `json:"vulnerability"`
	Related       []vulnerability `json:"relatedVulnerabilities"`
	Artifact      struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"artifact"`
}

type vulnerability struct {
	ID        string `json:"id"`
	Source    string `json:"dataSource"`
	Namespace string `json:"namespace"`
	Severity  string `json:"severity"`
}

func (s *Scanner) match(ctx context.Context, scratch, inventoryPath, outputName string) (matches, error) {
	outputPath := filepath.Join(scratch, outputName)
	if _, err := s.run(ctx, scratch, s.Grype, "sbom:"+inventoryPath, "--quiet", "--output", "json", "--file", outputPath); err != nil {
		return matches{}, err
	}
	var found matches
	if err := readJSON(outputPath, &found); err != nil {
		return matches{}, err
	}
	if found.Matches == nil {
		return matches{}, errors.New("the scanner gave no list of matches")
	}
	return found, nil
}

// checkDistribution refuses an image whose distribution Grype has no data
// for. Grype reports no vulnerability and no error for such an image, which
// would look like a clean one. If nothing matched, the same distribution is
// asked about very old versions of common packages.
func (s *Scanner) checkDistribution(ctx context.Context, scratch string, packages inventory, found matches) error {
	position := slices.IndexFunc(packages.artifacts, isSystemPackage)
	if position < 0 {
		return nil
	}
	if found.Distro.Name == "" || found.hasDistributionAlert() {
		return imagescan.ErrUnsupportedSystem
	}
	if found.matchedDistribution() {
		return nil
	}
	probePath := filepath.Join(scratch, probeFile)
	if err := packages.writeProbe(packages.artifacts[position], probePath); err != nil {
		return err
	}
	probed, err := s.match(ctx, scratch, probePath, probeMatchesFile)
	if err != nil {
		return err
	}
	if !probed.matchedDistribution() {
		return imagescan.ErrUnsupportedSystem
	}
	return nil
}

func isSystemPackage(artifact map[string]any) bool {
	kind, _ := artifact["type"].(string)
	return slices.Contains(systemPackages, kind)
}

func (m matches) hasDistributionAlert() bool {
	for _, entry := range m.AlertsByPackage {
		for _, alert := range entry.Alerts {
			if strings.HasPrefix(alert.Type, distroAlertPrefix) {
				return true
			}
		}
	}
	return false
}

func (m matches) matchedDistribution() bool {
	return slices.ContainsFunc(*m.Matches, func(found match) bool { return strings.Contains(found.Vulnerability.Namespace, distroNamespace) })
}

func (i inventory) writeProbe(template map[string]any, path string) error {
	var artifacts []map[string]any
	for _, name := range probeNames {
		artifacts = append(artifacts, map[string]any{
			"id": name, "name": name, "version": probeVersion, "type": template["type"], "language": "",
			"foundBy": template["foundBy"], "locations": []any{}, "licenses": []any{}, "cpes": []any{}, "purl": "",
		})
	}
	encoded, err := json.Marshal(artifacts)
	if err != nil {
		return err
	}
	probe := map[string]json.RawMessage{"artifacts": encoded, "artifactRelationships": json.RawMessage("[]")}
	for _, kept := range []string{"distro", "source", "descriptor", "schema"} {
		probe[kept] = i.content[kept]
	}
	content, err := json.Marshal(probe)
	if err != nil {
		return err
	}
	return os.WriteFile(path, content, fileMode)
}

func (m matches) findings() ([]advisory.Finding, error) {
	findings := []advisory.Finding{}
	for _, found := range *m.Matches {
		if found.Vulnerability.ID == "" || found.Artifact.Name == "" || found.Artifact.Type == "" {
			return nil, errors.New("a match has no vulnerability or no package")
		}
		finding := advisory.Finding{
			ID: found.Vulnerability.ID, Package: packageName(found.Artifact.Type, found.Artifact.Name), Severity: severityOf(found),
		}
		if strings.HasPrefix(found.Vulnerability.Source, webScheme) {
			finding.URL = found.Vulnerability.Source
		}
		for _, related := range found.Related {
			if related.ID != finding.ID && !slices.Contains(finding.Aliases, related.ID) {
				finding.Aliases = append(finding.Aliases, related.ID)
			}
		}
		findings = append(findings, finding)
	}
	return findings, nil
}

func packageName(kind, name string) string {
	if datasource, known := spellings[kind]; known {
		name = datasource.Canonical(name)
	}
	return kind + ":" + name
}

// severityOf prefers what the distribution says, because it knows how the package was built.
func severityOf(found match) facts.Severity {
	for _, source := range append([]vulnerability{found.Vulnerability}, found.Related...) {
		if severity, rated := severities[strings.ToLower(source.Severity)]; rated {
			return severity
		}
	}
	return facts.Unrated
}

func readJSON(path string, out any) error {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := json.NewDecoder(io.LimitReader(file, maxOutputBytes)).Decode(out); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if room := b.limit - b.Len(); room > 0 {
		b.Buffer.Write(data[:min(room, len(data))])
	}
	return len(data), nil
}

func (s *Scanner) run(ctx context.Context, directory, binary string, arguments ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, binary, arguments...) //nolint:gosec // the binary is set by the operator and the arguments are built here
	command.Dir = directory
	command.WaitDelay = killDelay
	command.Env = []string{
		"HOME=" + directory, "TMPDIR=" + directory, "XDG_CACHE_HOME=" + directory, "XDG_CONFIG_HOME=" + directory,
		"SYFT_CHECK_FOR_APP_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false",
		"GRYPE_DB_CACHE_DIR=" + s.DatabaseDirectory, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false",
	}
	output, diagnostics := &limitedBuffer{limit: maxOutputBytes}, &limitedBuffer{limit: maxDiagnostics}
	command.Stdout, command.Stderr = output, diagnostics
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(binary), err, strings.TrimSpace(diagnostics.String()))
	}
	return output.Bytes(), nil
}

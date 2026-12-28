// Package anchore scans images with Syft, which lists the packages in an
// image, and Grype, which looks them up in a vulnerability database. Both run
// as child processes of the scan worker.
package anchore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/packageversion"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	maxOutputBytes    = 512 << 20
	keptAtStart       = 1 << 10
	keptAtEnd         = 2 << 10
	omission          = " [...] "
	killDelay         = 5 * time.Second
	fileMode          = 0o600
	inventoryFile     = "inventory.json"
	matchesFile       = "matches.json"
	probeFile         = "probe.json"
	probeMatchesFile  = "probe-matches.json"
	probeVersion      = "0"
	distroNamespace   = ":distro:"
	distroAlertPrefix = "distro-"
	exploitedProvider = "kev"
	debianKind        = packageversion.Debian
	alpineChecksum    = "Q1"
	maxReadBytes      = 8 << 20
	permissionDigits  = 3
	decimalBase       = 10
	webScheme         = "https://"
)

var (
	sourceArchive = regexp.MustCompile(`^(.+)-[^-]+-[^-]+\.src\.rpm$`)

	// debianList matches the files in which dpkg lists the paths of a package.
	debianList = regexp.MustCompile(`^/var/lib/dpkg/info/([^/:]+)(?::[^/]+)?\.list$`)

	// probeNames are packages so common and so often vulnerable that any
	// maintained data about a distribution has entries for one of them.
	probeNames = []string{"curl", "expat", "glibc", "openssl"}

	// spellings lists the kinds of package whose name can be written in several ways.
	spellings = map[string]facts.Datasource{"python": facts.PyPI, "rust-crate": facts.Crates}

	fixStates = map[string]facts.FixState{"fixed": facts.FixAvailable, "not-fixed": facts.NoFix, "wont-fix": facts.WillNotFix}

	severities = map[string]facts.Severity{
		"critical": facts.Critical, "high": facts.High, "medium": facts.Moderate, "low": facts.Low, "negligible": facts.Low,
	}
)

// Scanner runs Syft and Grype. It never passes them --quiet, because then they
// do not print why they failed.
type Scanner struct {
	Syft     string
	Grype    string
	Versions string
	// DatabaseDirectory keeps Grype's database between scans.
	DatabaseDirectory string
	Logger            *slog.Logger
}

// New finds out the versions of both tools.
func New(ctx context.Context, syft, grype, databaseDirectory string, logger *slog.Logger) (*Scanner, error) {
	scanner := &Scanner{Syft: syft, Grype: grype, DatabaseDirectory: databaseDirectory, Logger: logger}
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

// Prepare implements imagescan.Scanner. A failed update is only logged as
// long as the database is recent enough. If it is not, the error says why the
// update failed.
func (s *Scanner) Prepare(ctx context.Context, notBefore time.Time) (time.Time, error) {
	_, updateErr := s.run(ctx, s.DatabaseDirectory, s.Grype, "db", "update")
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
	if updateErr != nil {
		s.Logger.WarnContext(ctx, "vulnerability database not updated", "built", status.Built, "error", updateErr)
	}
	return status.Built, nil
}

type inventory struct {
	content   map[string]json.RawMessage
	artifacts []map[string]any
}

// Scan implements imagescan.Scanner.
func (s *Scanner) Scan(ctx context.Context, layout, scratch string) (imagescan.Scanned, error) {
	inventoryPath := filepath.Join(scratch, inventoryFile)
	if _, err := s.run(ctx, scratch, s.Syft, "scan", "oci-dir:"+layout, "--output", "syft-json="+inventoryPath); err != nil {
		return imagescan.Scanned{}, err
	}
	var listed inventory
	if err := readJSON(inventoryPath, &listed.content); err != nil {
		return imagescan.Scanned{}, err
	}
	if err := json.Unmarshal(listed.content["artifacts"], &listed.artifacts); err != nil {
		return imagescan.Scanned{}, fmt.Errorf("inventory: %w", err)
	}
	packages, err := listed.packages()
	if err != nil {
		return imagescan.Scanned{}, err
	}
	files, settings, err := listed.files()
	if err != nil {
		return imagescan.Scanned{}, err
	}
	matched, err := s.match(ctx, scratch, inventoryPath, matchesFile)
	if err != nil {
		return imagescan.Scanned{}, err
	}
	problem, err := s.checkDistribution(ctx, scratch, listed, matched)
	if err != nil {
		return imagescan.Scanned{}, err
	}
	findings, err := matched.findings()
	if err != nil {
		return imagescan.Scanned{}, err
	}
	contents := advisory.Contents{Packages: packages, Findings: findings, System: strings.TrimSpace(matched.Distro.Name + " " + matched.Distro.Version), Settings: settings}
	return imagescan.Scanned{Contents: contents, SystemProblem: problem, Files: files}, nil
}

type fileEntry struct {
	Location struct {
		Path string `json:"path"`
	} `json:"location"`
	Metadata struct {
		Mode   int    `json:"mode"`
		Type   string `json:"type"`
		Target string `json:"linkDestination"`
		User   int    `json:"userID"`
		Group  int    `json:"groupID"`
	} `json:"metadata"`
	Content []byte `json:"contents"`
	Digests []struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	} `json:"digests"`
}

// describe turns an entry into one that can be compared. SHA-256 tells files
// apart. The package databases list MD5 in Debian, and in Alpine SHA-1 in a
// spelling of its own.
func (e fileEntry) describe() rootfs.Entry {
	entry := rootfs.Entry{
		Type: e.Metadata.Type, Mode: e.Metadata.Mode, User: e.Metadata.User, Group: e.Metadata.Group, Target: e.Metadata.Target, Content: e.Content,
	}
	for _, digest := range e.Digests {
		switch digest.Algorithm {
		case "sha256":
			entry.Digest = digest.Value
		case "md5":
			entry.Checksums = append(entry.Checksums, digest.Value)
		case "sha1":
			if sum, err := hex.DecodeString(digest.Value); err == nil {
				entry.Checksums = append(entry.Checksums, alpineChecksum+base64.StdEncoding.EncodeToString(sum))
			}
		}
	}
	return entry
}

// files reads the file tree and the configuration of the image. Syft writes
// the permissions as a decimal number with the digits of the octal one.
func (i inventory) files() (image *rootfs.Image, settings []rootfs.Setting, err error) {
	var source struct {
		Metadata struct {
			Config []byte `json:"config"`
		} `json:"metadata"`
	}
	var configuration struct {
		Config rootfs.Config `json:"config"`
	}
	var entries []fileEntry
	if i.content["files"] == nil || i.content["source"] == nil {
		return nil, nil, nil
	}
	if err := errors.Join(json.Unmarshal(i.content["source"], &source), json.Unmarshal(i.content["files"], &entries)); err != nil {
		return nil, nil, fmt.Errorf("files: %w", err)
	}
	if len(source.Metadata.Config) == 0 || len(entries) == 0 {
		return nil, nil, nil
	}
	if err := json.Unmarshal(source.Metadata.Config, &configuration); err != nil {
		return nil, nil, fmt.Errorf("image configuration: %w", err)
	}
	image = rootfs.New(configuration.Config)
	for _, entry := range entries {
		image.Add(entry.Location.Path, entry.describe())
		addListed(image, entry)
		switch entry.Metadata.Type {
		case rootfs.Regular, "HardLink":
			image.AddFile(entry.Location.Path, executable(entry.Metadata.Mode))
		case rootfs.Link:
			image.AddLink(entry.Location.Path, entry.Metadata.Target)
		}
	}
	i.addOwners(image)
	return image, rootfs.Settings(source.Metadata.Config), nil
}

// addListed records the paths dpkg lists for a package. Syft leaves out links
// and directories, because it reads the checksums of the files.
func addListed(image *rootfs.Image, entry fileEntry) {
	found := debianList.FindStringSubmatch(entry.Location.Path)
	if found == nil {
		return
	}
	for path := range strings.Lines(string(entry.Content)) {
		image.Own(strings.TrimSpace(path), packageName(debianKind, found[1]), "")
	}
}

// addOwners records in which files each package was found, and which files it
// lists with their checksums.
func (i inventory) addOwners(image *rootfs.Image) {
	for _, artifact := range i.artifacts {
		locations, _ := artifact["locations"].([]any)
		for _, location := range locations {
			described, _ := location.(map[string]any)
			if path := text(described, "path"); path != "" {
				image.Found(packageName(text(artifact, "type"), text(artifact, "name")), path)
			}
		}
		metadata, _ := artifact["metadata"].(map[string]any)
		files, _ := metadata["files"].([]any)
		for _, file := range files {
			described, _ := file.(map[string]any)
			if path := text(described, "path"); path != "" {
				digest, _ := described["digest"].(map[string]any)
				image.Own(path, packageName(text(artifact, "type"), text(artifact, "name")), text(digest, "value"))
			}
		}
	}
}

func executable(mode int) bool {
	for range permissionDigits {
		if mode%decimalBase%2 == 1 {
			return true
		}
		mode /= decimalBase
	}
	return false
}

func (i inventory) packages() ([]advisory.Package, error) {
	if len(i.artifacts) == 0 {
		return nil, imagescan.ErrNoPackages
	}
	var packages []advisory.Package
	for _, artifact := range i.artifacts {
		kind, name, version := text(artifact, "type"), text(artifact, "name"), text(artifact, "version")
		if kind == "" || name == "" {
			return nil, errors.New("a package has no name or no kind")
		}
		if strings.ContainsFunc(version, func(character rune) bool { return !unicode.IsPrint(character) }) {
			version = ""
		}
		entry := advisory.Package{Name: packageName(kind, name), Version: version}
		if isSystemPackage(artifact) {
			entry.Origin = originOf(artifact, name)
		}
		packages = append(packages, entry)
	}
	return packages, nil
}

// originOf returns the source package. Each distribution records it in its own field, and leaves it out if the name is the same.
func originOf(artifact map[string]any, name string) string {
	metadata, _ := artifact["metadata"].(map[string]any)
	if match := sourceArchive.FindStringSubmatch(text(metadata, "sourceRpm")); match != nil {
		return match[1]
	}
	return cmp.Or(text(metadata, "source"), text(metadata, "originPackage"), text(metadata, "basePackage"), name)
}

func text(fields map[string]any, name string) string {
	value, _ := fields[name].(string)
	return value
}

type matches struct {
	Matches *[]match `json:"matches"`
	Distro  struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"distro"`
	Descriptor struct {
		Database struct {
			Providers map[string]json.RawMessage `json:"providers"`
		} `json:"db"`
	} `json:"descriptor"`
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
	Fix       struct {
		State string `json:"state"`
	} `json:"fix"`
	Exploited []json.RawMessage `json:"knownExploited"`
}

func (s *Scanner) match(ctx context.Context, scratch, inventoryPath, outputName string) (matches, error) {
	outputPath := filepath.Join(scratch, outputName)
	if _, err := s.run(ctx, scratch, s.Grype, "sbom:"+inventoryPath, "--output", "json", "--file", outputPath); err != nil {
		return matches{}, err
	}
	var found matches
	if err := readJSON(outputPath, &found); err != nil {
		return matches{}, err
	}
	if found.Matches == nil {
		return matches{}, errors.New("the scanner gave no list of matches")
	}
	if _, listed := found.Descriptor.Database.Providers[exploitedProvider]; !listed {
		return matches{}, errors.New("the vulnerability database does not say what is known to be exploited")
	}
	return found, nil
}

// checkDistribution says whether Grype has data for the distribution of an
// image. If it has none, it reports no vulnerability and no error, which would
// look like a clean image. So if nothing matched, the same distribution is
// asked about very old versions of common packages.
func (s *Scanner) checkDistribution(ctx context.Context, scratch string, packages inventory, found matches) (problem, err error) {
	position := slices.IndexFunc(packages.artifacts, isSystemPackage)
	switch {
	case position < 0:
		return nil, nil
	case found.Distro.Name == "":
		return imagescan.ErrUnsupportedSystem, nil
	case found.hasDistributionAlert():
		return imagescan.ErrExpiredSystem, nil
	case found.matchedDistribution():
		return nil, nil
	}
	probePath := filepath.Join(scratch, probeFile)
	if err := packages.writeProbe(packages.artifacts[position], probePath); err != nil {
		return nil, err
	}
	probed, err := s.match(ctx, scratch, probePath, probeMatchesFile)
	if err != nil {
		return nil, err
	}
	if !probed.matchedDistribution() {
		return imagescan.ErrUnsupportedSystem, nil
	}
	return nil, nil
}

func isSystemPackage(artifact map[string]any) bool {
	return slices.Contains(advisory.SystemKinds, text(artifact, "type"))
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
			Exploited: isExploited(found), Fix: fixOf(found),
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

func isExploited(found match) bool {
	return slices.ContainsFunc(append([]vulnerability{found.Vulnerability}, found.Related...), func(source vulnerability) bool { return len(source.Exploited) > 0 })
}

func fixOf(found match) facts.FixState {
	if state, known := fixStates[found.Vulnerability.Fix.State]; known {
		return state
	}
	return facts.FixUnknown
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

// excerpt keeps the start and the end of what a tool prints. Warnings come
// first and the error last, but a crash prints its reason before a long trace.
type excerpt struct {
	start, end []byte
	cut        bool
}

func (e *excerpt) Write(data []byte) (int, error) {
	room := min(keptAtStart-len(e.start), len(data))
	e.start = append(e.start, data[:room]...)
	e.end = append(e.end, data[room:]...)
	if excess := len(e.end) - keptAtEnd; excess > 0 {
		e.end = slices.Delete(e.end, 0, excess)
		e.cut = true
	}
	return len(data), nil
}

func (e *excerpt) String() string {
	separator := ""
	if e.cut {
		separator = omission
	}
	return strings.TrimSpace(string(e.start) + separator + string(e.end))
}

func (s *Scanner) run(ctx context.Context, directory, binary string, arguments ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, binary, arguments...) //nolint:gosec // the binary is set by the operator and the arguments are built here
	command.Dir = directory
	command.WaitDelay = killDelay
	command.Env = []string{
		"HOME=" + directory, "TMPDIR=" + directory, "XDG_CACHE_HOME=" + directory, "XDG_CONFIG_HOME=" + directory,
		"SYFT_CHECK_FOR_APP_UPDATE=false", "SYFT_FILE_METADATA_SELECTION=all", "SYFT_FILE_METADATA_DIGESTS=sha256,md5,sha1",
		"SYFT_FILE_CONTENT_GLOBS=" + strings.Join(rootfs.ReadPatterns(), ","), "SYFT_FILE_CONTENT_SKIP_FILES_ABOVE_SIZE=" + strconv.Itoa(maxReadBytes), "GRYPE_CHECK_FOR_APP_UPDATE=false",
		"GRYPE_DB_CACHE_DIR=" + s.DatabaseDirectory, "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_VALIDATE_AGE=false",
	}
	output, diagnostics := &limitedBuffer{limit: maxOutputBytes}, &excerpt{}
	command.Stdout, command.Stderr = output, diagnostics
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(binary), err, diagnostics)
	}
	return output.Bytes(), nil
}

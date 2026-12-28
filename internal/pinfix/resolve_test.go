package pinfix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	pullHead = "7eeea456020ae9054cee3266e5f0e2e7aae66483"
	pullBase = "6329337646c7f3e8bcc7e4a65900ee2fd87f5973"
)

type recordedReleases struct {
	releases map[string]github.Release
	branch   string
	err      error
}

func (r recordedReleases) Release(_ context.Context, credentialRepository, upstream, tag string) (github.Release, error) {
	if credentialRepository != "acme/shop" {
		return github.Release{}, fmt.Errorf("read with the credential of %s", credentialRepository)
	}
	release, found := r.releases[upstream+"@"+tag]
	if !found {
		return github.Release{}, github.ErrNotFound
	}
	return release, nil
}

func (r recordedReleases) DefaultBranch(context.Context, string, string) (string, error) {
	return r.branch, r.err
}

type recordedDownloads struct {
	files   map[string][]byte
	digests map[string]string
	broken  map[string]bool
}

func (d recordedDownloads) Fetch(_ context.Context, address string, limit int64) ([]byte, error) {
	content, found := d.files[address]
	switch {
	case d.broken[address] || int64(len(content)) > limit:
		return nil, fmt.Errorf("%s answered 500", address)
	case !found:
		return nil, fmt.Errorf("no file at %s: %w", address, ErrAbsent)
	}
	return content, nil
}

func (d recordedDownloads) Digest(_ context.Context, address string, _ int64) (string, error) {
	digest, found := d.digests[address]
	if !found {
		return "", fmt.Errorf("no file at %s", address)
	}
	return digest, nil
}

func (d recordedDownloads) Stream(ctx context.Context, address string, limit int64, to io.Writer) error {
	content, err := d.Fetch(ctx, address, limit)
	if err != nil {
		return err
	}
	_, err = io.Copy(to, iotest.HalfReader(bytes.NewReader(content)))
	return err
}

func grypeRelease(t *testing.T) github.Release {
	t.Helper()
	return recordedRelease(t, "grype-0.124.0/release.json")
}

func recordedRelease(t *testing.T, name string) github.Release {
	t.Helper()
	var release github.Release
	if err := json.Unmarshal(recorded(t, name), &release); err != nil {
		t.Fatal(err)
	}
	return release
}

func grypeReleases(t *testing.T) map[string]github.Release {
	t.Helper()
	return map[string]github.Release{"anchore/grype@v0.124.0": grypeRelease(t), "anchore/grype@v0.122.1": recordedRelease(t, "grype-0.124.0/release-v0.122.1.json")}
}

func grypeDownloads(t *testing.T) recordedDownloads {
	t.Helper()
	downloads := recordedDownloads{files: map[string][]byte{}, digests: map[string]string{}}
	for _, name := range []string{grypeChecksums, grypeChecksums + ".sigstore.json"} {
		downloads.files["https://github.com/anchore/grype/releases/download/v0.124.0/"+name] = recorded(t, "grype-0.124.0/"+name)
	}
	for line := range strings.Lines(string(recorded(t, "grype-0.124.0/downloads.txt"))) {
		sum, address, _ := strings.Cut(strings.TrimSpace(line), "  ")
		downloads.digests[address] = sum
	}
	return downloads
}

func grypeResolver(t *testing.T) Resolver {
	t.Helper()
	return Resolver{
		Releases:   recordedReleases{releases: grypeReleases(t), branch: "main"},
		Downloads:  grypeDownloads(t),
		Signatures: Sigstore{Trust: recordedTrust(t)},
	}
}

type recordedFiles struct {
	files map[string][]byte
	err   error
}

func (f recordedFiles) Compare(_ context.Context, repository, base, head string) (github.Comparison, error) {
	if repository != "acme/shop" || base != pullBase || head != pullHead {
		return github.Comparison{}, fmt.Errorf("compared %s %s...%s", repository, base, head)
	}
	return github.Comparison{MergeBase: pullBase, Files: []change.File{
		{Path: "Dockerfile", SHA: "bot", Status: "modified"},
		{Path: "README.md", SHA: "readme", Status: "modified"},
		{Path: "images/Dockerfile", SHA: "new", Status: "added"},
	}}, f.err
}

func (f recordedFiles) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	if commit != pullBase {
		return nil, fmt.Errorf("tree of %s", commit)
	}
	return []github.TreeEntry{{Path: "Dockerfile", Mode: github.ModeFile, Type: "blob", SHA: "base"}}, nil
}

func (f recordedFiles) Blob(_ context.Context, _, sha string) ([]byte, error) {
	content, found := f.files[sha]
	if !found {
		return nil, fmt.Errorf("no blob %s", sha)
	}
	return content, nil
}

func grypeFiles(t *testing.T) recordedFiles {
	t.Helper()
	return recordedFiles{files: map[string][]byte{"base": recorded(t, "grype-0.124.0/base.txt"), "bot": recorded(t, "grype-0.124.0/bot.txt")}}
}

func grypePull() Pull {
	return Pull{
		Repository: "acme/shop", Number: 47, URL: "https://github.com/acme/shop/pull/47", Title: "Update dependency anchore/grype to v0.124.0",
		HeadSHA: pullHead, HeadBranch: "renovate/anchore-grype-0.x", BaseSHA: pullBase, BaseBranch: "main",
	}
}

func TestPlanTheFixThatWasMadeByHandForGrype(t *testing.T) {
	t.Parallel()
	planner := Planner{Files: grypeFiles(t), Resolver: grypeResolver(t), Prefix: "agent/peephole/"}
	proposal, planned, err := planner.Plan(t.Context(), grypePull())
	if err != nil || planned != Fixable {
		t.Fatalf("planned %v, %v", planned, err)
	}
	if proposal.Branch != "agent/peephole/pins-47" || len(proposal.Changes) != 1 {
		t.Fatalf("proposal = %+v", proposal)
	}
	if got := proposal.Changes[0]; got.Path != "Dockerfile" || got.Mode != github.ModeFile || string(got.After) != string(recorded(t, "grype-0.124.0/fixed.txt")) {
		t.Fatalf("the fix differs from the one made by hand:\n%s", got.After)
	}
	evidence := proposal.Resolutions[0].Evidence
	if len(evidence) != 2 || evidence[0].Signer == nil || !evidence[0].GitHubDigest || evidence[1].New != newARM64 {
		t.Fatalf("evidence = %+v", evidence)
	}
}

func TestPlanRefusesAFileOverTheLimit(t *testing.T) {
	t.Parallel()
	files := grypeFiles(t)
	for name, content := range files.files {
		files.files[name] = append(content, bytes.Repeat([]byte("#"), maxFileBytes)...)
	}
	proposal, planned, err := Planner{Files: files, Resolver: grypeResolver(t)}.Plan(t.Context(), grypePull())
	if !errors.Is(err, ErrTooLarge) || planned == Fixable || len(proposal.Changes) != 0 || !strings.Contains(err.Error(), "Dockerfile") {
		t.Fatalf("planned %v, proposal %+v, %v", planned, proposal, err)
	}
}

// lockedFiles adds a lock file to the change and the base of recordedFiles.
type lockedFiles struct{ recordedFiles }

func (f lockedFiles) Compare(ctx context.Context, repository, base, head string) (github.Comparison, error) {
	comparison, err := f.recordedFiles.Compare(ctx, repository, base, head)
	lock := change.File{Path: "pnpm-lock.yaml", SHA: "lock-bot", Status: "modified", Patch: "+        version: 1.3.1"}
	comparison.Files = append([]change.File{lock}, comparison.Files...)
	return comparison, err
}

func (f lockedFiles) Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error) {
	entries, err := f.recordedFiles.Tree(ctx, repository, commit)
	return append(entries, github.TreeEntry{Path: "pnpm-lock.yaml", Mode: github.ModeFile, Type: "blob", SHA: "lock-base"}), err
}

func TestPlanPassesOverALargeLockFile(t *testing.T) {
	t.Parallel()
	lock := func(version string) []byte {
		return []byte("importers:\n  .:\n    dependencies:\n      tool:\n        specifier: " + version + "\n        version: " + version + "\n#" + strings.Repeat("x", maxFileBytes))
	}
	files := lockedFiles{grypeFiles(t)}
	files.files["lock-base"], files.files["lock-bot"] = lock("1.3.0"), lock("1.3.1")
	proposal, planned, err := Planner{Files: files, Resolver: grypeResolver(t)}.Plan(t.Context(), grypePull())
	if err != nil || planned != Fixable || len(proposal.Changes) != 1 || proposal.Changes[0].Path != "Dockerfile" {
		t.Fatalf("planned %v, proposal %+v, %v", planned, proposal, err)
	}
}

func TestPlanNothingWithoutStaleChecksums(t *testing.T) {
	t.Parallel()
	files := grypeFiles(t)
	files.files["bot"] = recorded(t, "grype-0.124.0/fixed.txt")
	if _, planned, err := (Planner{Files: files, Resolver: grypeResolver(t)}).Plan(t.Context(), grypePull()); planned != NoneLeftBehind || err != nil {
		t.Fatalf("planned %v, %v", planned, err)
	}
	files.err = errors.New("compare failed")
	if _, _, err := (Planner{Files: files, Resolver: grypeResolver(t)}).Plan(t.Context(), grypePull()); err == nil {
		t.Fatal("a failed comparison planned something")
	}
}

// changedFiles is a change of the given files, with the content of each before
// and after it.
type changedFiles struct {
	files         []change.File
	mode          string
	before, after string
}

func (f changedFiles) Compare(context.Context, string, string, string) (github.Comparison, error) {
	return github.Comparison{MergeBase: pullBase, Files: f.files}, nil
}

func (f changedFiles) Tree(context.Context, string, string) ([]github.TreeEntry, error) {
	return []github.TreeEntry{{Path: "Dockerfile", Mode: f.mode, SHA: "before"}, {Path: "role.yml", Mode: f.mode, SHA: "before"}}, nil
}

func (f changedFiles) Blob(_ context.Context, _, sha string) ([]byte, error) {
	return []byte(map[string]string{"before": f.before, "after": f.after}[sha]), nil
}

func TestPlanTellsNoneLeftBehindFromWhatGetsNoFix(t *testing.T) {
	t.Parallel()
	const digest = "@sha256:" + newARM64
	add := func(sum string) string {
		return "\nADD --checksum=sha256:" + sum + " https://github.com/o/r/releases/download/v${V}/r.tgz /r.tgz\n"
	}
	other := func(argument, sum string) string {
		return "\nADD --checksum=sha256:" + sum + " https://github.com/o/w/releases/download/v${" + argument + "}/w.tgz /w.tgz\n"
	}
	modified := func(path string) change.File {
		return change.File{Path: path, SHA: "after", Status: "modified", Patch: "+tool_version: 2"}
	}
	for name, test := range map[string]struct {
		file          change.File
		mode          string
		before, after string
		want          Result
	}{
		"the version moved with its checksum":        {file: modified("Dockerfile"), before: "ARG V=1" + add(oldAMD64), after: "ARG V=2" + add(newAMD64), want: NoneLeftBehind},
		"a file without a checksum":                  {file: modified("Dockerfile"), before: "ARG V=1", after: "ARG V=2", want: NoneLeftBehind},
		"only the digest of an image stayed":         {file: modified("Dockerfile"), before: "FROM a" + digest + "\nARG V=1", after: "FROM a" + digest + "\nARG V=2", want: NoneLeftBehind},
		"the digest of an image became a checksum":   {file: modified("Dockerfile"), before: "FROM a" + digest, after: "RUN echo " + newARM64, want: NoneLeftBehind},
		"a sum that was a digest as well stayed":     {file: modified("Dockerfile"), before: "RUN echo " + newARM64 + "\nFROM a" + digest, after: "RUN true " + newARM64, want: NotFixable},
		"a line was added and the checksum stayed":   {file: modified("Dockerfile"), before: "ARG V=1" + add(oldAMD64), after: "ARG V=2\nRUN true" + add(oldAMD64), want: NotFixable},
		"a checksum that nothing pairs stayed":       {file: modified("Dockerfile"), before: "ARG V=1\nRUN check " + oldAMD64, after: "ARG V=2\nRUN check " + oldAMD64, want: NotFixable},
		"a checksum stayed in capitals":              {file: modified("role.yml"), before: "tool_version: 1\nsum: " + oldAMD64, after: "tool_version: 2\nsum: " + strings.ToUpper(oldAMD64), want: NotFixable},
		"another tool kept its version and checksum": {file: modified("Dockerfile"), before: "ARG V=1\nARG W=3" + add(oldAMD64) + other("W", oldARM64), after: "ARG V=2\nARG W=3" + add(newAMD64) + other("W", oldARM64), want: NoneLeftBehind},
		"another tool moved without its checksum":    {file: modified("Dockerfile"), before: "ARG V=1\nARG W=3" + add(oldAMD64) + other("W", oldARM64), after: "ARG V=2\nARG W=4" + add(newAMD64) + other("W", oldARM64), want: NotFixable},
		"an address that cannot be written out":      {file: modified("Dockerfile"), before: "ARG V=1" + add(oldAMD64) + other("X", oldARM64), after: "ARG V=2" + add(newAMD64) + other("X", oldARM64), want: NotFixable},
		"an argument with two values":                {file: modified("Dockerfile"), before: "ARG W=3" + other("W", oldARM64), after: "ARG W=3\nARG W=4" + other("W", oldARM64), want: NotFixable},
		"an argument declared again in a stage":      {file: modified("Dockerfile"), before: "ARG V=1\nARG W=3\nFROM a\nARG W" + add(oldAMD64) + other("W", oldARM64), after: "ARG V=2\nARG W=3\nFROM a\nARG W" + add(newAMD64) + other("W", oldARM64), want: NoneLeftBehind},
		"an argument that another line refers to":    {file: modified("Dockerfile"), before: "ARG W=3\nRUN true" + other("W", oldARM64) + "RUN echo $W ${W}", after: "ARG W=3\nRUN false" + other("W", oldARM64) + "RUN echo $W ${W}", want: NoneLeftBehind},
		"ENV moved the version":                      {file: modified("Dockerfile"), before: "ARG V=1\nENV V=1" + add(oldAMD64), after: "ARG V=1\nENV V=2" + add(oldAMD64), want: NotFixable},
		"ENV moved the version on a line of its own": {file: modified("Dockerfile"), before: "ARG V=1\nENV A=1 \\\n  V=1" + add(oldAMD64), after: "ARG V=1\nENV A=1 \\\n  V=2" + add(oldAMD64), want: NotFixable},
		"ENV takes the version from another one":     {file: modified("Dockerfile"), before: "ARG V=1\nENV W=1\nENV V=$W" + add(oldAMD64), after: "ARG V=1\nENV W=2\nENV V=$W" + add(oldAMD64), want: NotFixable},
		"a line with two arguments was added":        {file: modified("Dockerfile"), before: "ARG V=1" + add(oldAMD64), after: "ARG V=1\nARG V=2 W=1" + add(oldAMD64), want: NotFixable},
		"an argument that names one that moved":      {file: modified("Dockerfile"), before: "ARG W=1\nARG V=$W" + add(oldAMD64), after: "ARG W=2\nARG V=$W" + add(oldAMD64), want: NotFixable},
		"an address with a default that moved":       {file: modified("Dockerfile"), before: "ARG W=1" + other("W:-0", oldARM64), after: "ARG W=2" + other("W:-0", oldARM64), want: NotFixable},
		"a file as it was before":                    {file: modified("role.yml"), before: "sum: " + oldAMD64, after: "sum: " + oldAMD64, want: NoneLeftBehind},
		"a link":                                     {file: modified("Dockerfile"), mode: "120000", want: NotFixable},
		"a renamed Dockerfile":                       {file: change.File{Path: "Dockerfile", SHA: "after", Status: "renamed"}, want: NotFixable},
		"a YAML file whose patch adds no version":    {file: change.File{Path: "role.yml", SHA: "after", Status: "modified", Patch: "+tool_tag: 2"}, want: NotFixable},
		"a YAML file whose patch GitHub leaves out":  {file: change.File{Path: "role.yml", SHA: "after", Status: "modified"}, want: NotFixable},
		"an added Dockerfile":                        {file: change.File{Path: "Dockerfile", SHA: "after", Status: "added"}, want: NoneLeftBehind},
		"a removed Dockerfile":                       {file: change.File{Path: "Dockerfile", Status: "removed"}, want: NoneLeftBehind},
		"a file of another kind":                     {file: modified("versions.txt"), want: NoneLeftBehind},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := changedFiles{files: []change.File{test.file, {Path: "README.md", Status: "modified"}}, mode: test.mode, before: test.before, after: test.after}
			if files.mode == "" {
				files.mode = github.ModeFile
			}
			proposal, planned, err := (Planner{Files: files}).Plan(t.Context(), grypePull())
			if err != nil || planned != test.want || len(proposal.Changes) != 0 {
				t.Fatalf("planned %v, want %v, %v", planned, test.want, err)
			}
		})
	}
}

func TestResolveWaitsForTheFilesOfANewRelease(t *testing.T) {
	t.Parallel()
	const original = "https://github.com/o/r/releases/download/v1/r.tgz"
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	download, sums := github.Asset{Name: "r.tgz"}, github.Asset{Name: "checksums.txt", URL: "https://x.example/sums"}
	bundle, openPGP := github.Asset{Name: "checksums.txt.sigstore.json"}, github.Asset{Name: "checksums.txt.asc"}
	oldSums := github.Asset{Name: "checksums.txt", URL: "https://x.example/old"}
	oldDownload := github.Asset{Name: "r.tgz", Digest: "sha256:" + oldAMD64}
	for name, test := range map[string]struct {
		assets  []github.Asset
		age     time.Duration
		undated bool
		old     []github.Asset
		keys    map[string]Keyring
		listed  string
		failure error
		want    error
		waits   bool
	}{
		"no checksum file yet":                      {assets: []github.Asset{download}, waits: true},
		"no download yet":                           {assets: []github.Asset{sums}, waits: true},
		"no file yet":                               {waits: true},
		"almost six hours old":                      {age: RetryAfter - time.Second, waits: true},
		"six hours old":                             {assets: []github.Asset{download}, age: RetryAfter, want: ErrNoChecksums},
		"a release without a date":                  {assets: []github.Asset{download}, undated: true, want: ErrNoChecksums},
		"the old release has only GitHub's digest":  {assets: []github.Asset{download}, old: []github.Asset{oldDownload}, want: ErrNoChecksums},
		"the old release has two checksum files":    {assets: []github.Asset{download}, old: []github.Asset{oldDownload, oldSums, {Name: "SHA256SUMS"}}, want: ErrNoChecksums},
		"the old checksum file lists another sum":   {assets: []github.Asset{download}, listed: oldARM64 + "  r.tgz\n", want: ErrNoChecksums},
		"the old checksum file lists no such file":  {assets: []github.Asset{download}, listed: oldAMD64 + "  other.tgz\n", want: ErrNoChecksums},
		"the old checksum file is gone":             {assets: []github.Asset{download}, failure: &DownloadStatusError{Status: http.StatusNotFound}, want: ErrNoChecksums},
		"the old checksum file is not read for now": {assets: []github.Asset{download}, failure: &DownloadStatusError{Status: http.StatusBadGateway}, waits: true},
		"two checksum files":                        {assets: []github.Asset{download, sums, {Name: "SHA256SUMS"}}, want: ErrNoChecksums},
		"a signature that cannot be verified":       {assets: []github.Asset{download, sums, {Name: "checksums.txt.minisig"}}, want: ErrUnverifiable},
		"no bundle yet":                             {assets: []github.Asset{download, sums}, old: []github.Asset{oldDownload, oldSums, bundle}, waits: true},
		"no bundle after six hours":                 {assets: []github.Asset{download, sums}, old: []github.Asset{oldDownload, oldSums, bundle}, age: RetryAfter, want: ErrSignature},
		"no bundle in a release without a date":     {assets: []github.Asset{download, sums}, old: []github.Asset{oldDownload, oldSums, bundle}, undated: true, want: ErrSignature},
		"no OpenPGP signature yet":                  {assets: []github.Asset{download, sums}, old: []github.Asset{oldDownload, oldSums, openPGP}, waits: true},
		"no OpenPGP signature yet, with keys":       {assets: []github.Asset{download, sums}, old: []github.Asset{oldDownload, oldSums, openPGP}, keys: map[string]Keyring{"o/r": {}}, waits: true},
		"no OpenPGP signature before, with keys":    {assets: []github.Asset{download, sums}, keys: map[string]Keyring{"o/r": {}}, want: ErrSignature},
		"an OpenPGP signature and no bundle yet":    {assets: []github.Asset{download, sums, openPGP}, old: []github.Asset{oldDownload, oldSums, openPGP, bundle}, waits: true},
		"an OpenPGP signature as before":            {assets: []github.Asset{download, sums, openPGP}, old: []github.Asset{oldDownload, oldSums, openPGP}, want: ErrUnverifiable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver := syntheticRelease()
			releases := resolver.Releases.(recordedReleases).releases
			published := now.Add(-test.age)
			release := github.Release{Tag: "v2", Assets: test.assets, PublishedAt: &published}
			if test.undated {
				release.PublishedAt = nil
			}
			if test.old == nil {
				test.old = []github.Asset{oldDownload, oldSums}
			}
			if test.listed == "" {
				test.listed = oldAMD64 + "  r.tgz\n"
			}
			releases["o/r@v2"], releases["o/r@v1"] = release, github.Release{Tag: "v1", Assets: test.old}
			resolver.Downloads.(recordedDownloads).files[oldSums.URL] = []byte(test.listed)
			resolver.Downloads = failingDownloads{Downloads: resolver.Downloads, err: &test.failure}
			resolver.Now, resolver.Keys = func() time.Time { return now }, test.keys
			_, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale(original))
			if err == nil || Transient(err) != test.waits || refusesCommit(err) == test.waits || errors.Is(err, ErrNotUploaded) != (test.waits && test.failure == nil) || test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("err = %v, transient %v", err, Transient(err))
			}
		})
	}
}

func TestPlanRefusesWhatItCannotResolve(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]func(*Resolver, *recordedFiles){
		"no base file": func(_ *Resolver, files *recordedFiles) { delete(files.files, "base") },
		"no head file": func(_ *Resolver, files *recordedFiles) { delete(files.files, "bot") },
		"no release":   func(resolver *Resolver, _ *recordedFiles) { resolver.Releases = recordedReleases{} },
		"no default": func(resolver *Resolver, _ *recordedFiles) {
			resolver.Releases = recordedReleases{releases: grypeReleases(t), err: errors.New("x")}
		},
		"another workflow": func(resolver *Resolver, _ *recordedFiles) {
			resolver.Releases = recordedReleases{releases: grypeReleases(t), branch: "dev"}
		},
		"no checksum file": func(resolver *Resolver, _ *recordedFiles) {
			delete(resolver.Downloads.(recordedDownloads).files, "https://github.com/anchore/grype/releases/download/v0.124.0/"+grypeChecksums)
		},
		"no bundle": func(resolver *Resolver, _ *recordedFiles) {
			delete(resolver.Downloads.(recordedDownloads).files, "https://github.com/anchore/grype/releases/download/v0.124.0/"+grypeChecksums+".sigstore.json")
		},
		"no download": func(resolver *Resolver, _ *recordedFiles) {
			delete(resolver.Downloads.(recordedDownloads).digests, grypeARM64)
		},
		"another download": func(resolver *Resolver, _ *recordedFiles) {
			resolver.Downloads.(recordedDownloads).digests[grypeARM64] = newAMD64
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver, files := grypeResolver(t), grypeFiles(t)
			broken(&resolver, &files)
			if proposal, _, err := (Planner{Files: files, Resolver: resolver}).Plan(t.Context(), grypePull()); err == nil {
				t.Fatalf("planned %+v", proposal)
			}
		})
	}
}

func syntheticRelease(assets ...github.Asset) Resolver {
	return Resolver{
		Releases: recordedReleases{releases: map[string]github.Release{
			"o/r@v2": {Tag: "v2", Assets: assets},
			"o/r@v1": {Tag: "v1", Assets: []github.Asset{{Name: "r.tgz", Digest: "sha256:" + oldAMD64}, {Name: "checksums.txt"}}},
		}, branch: "main"},
		Downloads:  recordedDownloads{files: map[string][]byte{"https://x.example/sums": []byte(newAMD64 + "  r.tgz\n")}, digests: map[string]string{"https://github.com/o/r/releases/download/v2/r.tgz": newAMD64}},
		Signatures: Sigstore{},
	}
}

func syntheticStale(previous string) Stale {
	return Stale{Path: "Dockerfile", Variable: "V", From: "1", To: "2", Pins: []Pin{{Line: 2, Sum: oldAMD64, URL: "https://github.com/o/r/releases/download/v2/r.tgz", Previous: previous}}}
}

func TestResolveAnUnsignedChecksumFile(t *testing.T) {
	t.Parallel()
	resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, github.Asset{Name: "checksums.txt", URL: "https://x.example/sums"})
	resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale("https://github.com/o/r/releases/download/v1/r.tgz"))
	if err != nil || len(resolution.Evidence) != 1 || resolution.Evidence[0].Signer != nil || resolution.Evidence[0].GitHubDigest || resolution.Sums()[2] != newAMD64 {
		t.Fatalf("resolution = %+v, %v", resolution, err)
	}
}

func TestResolveAnOldSumByTheOldChecksumFile(t *testing.T) {
	t.Parallel()
	resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, github.Asset{Name: "checksums.txt", URL: "https://x.example/sums"})
	resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz"}, {Name: "checksums.txt", URL: "https://x.example/old"}}}
	resolver.Downloads.(recordedDownloads).files["https://x.example/old"] = []byte(oldAMD64 + "  r.tgz\n")
	if resolution, err := resolver.Resolve(t.Context(), "acme/shop", syntheticStale("https://github.com/o/r/releases/download/v1/r.tgz")); err != nil || resolution.Sums()[2] != newAMD64 {
		t.Fatalf("resolution = %+v, %v", resolution, err)
	}
}

func TestResolveRefuses(t *testing.T) {
	t.Parallel()
	sums := github.Asset{Name: "checksums.txt", URL: "https://x.example/sums"}
	moved := "https://github.com/someone/r/releases/download/v1/r.tgz"
	original := "https://github.com/o/r/releases/download/v1/r.tgz"
	for name, test := range map[string]struct {
		resolver Resolver
		previous string
		want     error
	}{
		"another repository":   {syntheticRelease(github.Asset{Name: "r.tgz"}, sums), moved, nil},
		"an unparsable before": {syntheticRelease(github.Asset{Name: "r.tgz"}, sums), "https://example.com/r.tgz", nil},
		"no such file":         {syntheticRelease(sums), original, nil},
		"no checksum file":     {syntheticRelease(github.Asset{Name: "r.tgz"}), original, ErrNoChecksums},
		"GitHub disagrees":     {syntheticRelease(github.Asset{Name: "r.tgz", Digest: "sha256:" + newARM64}, sums), original, ErrMismatch},
		"a missing sum": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Downloads.(recordedDownloads).files["https://x.example/sums"] = []byte(newAMD64 + "  other.tgz\n")
			return resolver
		}(), original, nil},
		"the old sum": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Downloads.(recordedDownloads).files["https://x.example/sums"] = []byte(oldAMD64 + "  r.tgz\n")
			return resolver
		}(), original, ErrMismatch},
		"a draft": {func() Resolver {
			resolver := syntheticRelease()
			resolver.Releases.(recordedReleases).releases["o/r@v2"] = github.Release{Tag: "v2", Draft: true}
			return resolver
		}(), original, nil},
		"a bundle removed": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz", Digest: "sha256:" + oldAMD64}, {Name: "checksums.txt"}, {Name: "checksums.txt.sigstore.json"}}}
			return resolver
		}(), original, ErrSignature},
		"no old release": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			delete(resolver.Releases.(recordedReleases).releases, "o/r@v1")
			return resolver
		}(), original, nil},
		"an old sum of another file": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz", Digest: "sha256:" + oldARM64}, {Name: "checksums.txt"}}}
			return resolver
		}(), original, ErrMismatch},
		"an old sum the old checksum file does not list": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz"}, {Name: "checksums.txt", URL: "https://x.example/old"}}}
			resolver.Downloads.(recordedDownloads).files["https://x.example/old"] = []byte(oldARM64 + "  r.tgz\n")
			return resolver
		}(), original, ErrMismatch},
		"no old checksum file": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz"}, {Name: "checksums.txt", URL: "https://x.example/gone"}}}
			return resolver
		}(), original, nil},
		"no old file": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "checksums.txt"}}}
			return resolver
		}(), original, nil},
		"no old digest or checksum file": {func() Resolver {
			resolver := syntheticRelease(github.Asset{Name: "r.tgz"}, sums)
			resolver.Releases.(recordedReleases).releases["o/r@v1"] = github.Release{Tag: "v1", Assets: []github.Asset{{Name: "r.tgz"}}}
			return resolver
		}(), original, ErrNoChecksums},
		"an unreadable bundle": {syntheticRelease(github.Asset{Name: "r.tgz"}, sums, github.Asset{Name: "checksums.txt.sigstore.json", URL: "https://x.example/missing"}), original, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := test.resolver.Resolve(t.Context(), "acme/shop", syntheticStale(test.previous))
			if err == nil || test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestHTTPDownloads(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/missing":
			writer.WriteHeader(http.StatusNotFound)
			return
		case "/refused":
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(writer, "hello\n")
	}))
	t.Cleanup(server.Close)
	downloads := HTTPDownloads{Client: server.Client()}
	if content, err := downloads.Fetch(t.Context(), server.URL+"/file", 6); err != nil || string(content) != "hello\n" {
		t.Fatalf("Fetch = %q, %v", content, err)
	}
	const helloSum = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
	if digest, err := downloads.Digest(t.Context(), server.URL+"/file", 6); err != nil || digest != helloSum {
		t.Fatalf("Digest = %s, %v", digest, err)
	}
	var status *DownloadStatusError
	if _, err := downloads.Digest(t.Context(), server.URL+"/missing", 6); !errors.As(err, &status) || status.Status != http.StatusNotFound || err.Error() != "answered 404" {
		t.Fatalf("a missing file: %v", err)
	}
	var streamed bytes.Buffer
	if err := downloads.Stream(t.Context(), server.URL+"/file", 6, &streamed); err != nil || streamed.String() != "hello\n" {
		t.Fatalf("Stream = %q, %v", streamed.String(), err)
	}
	for name, call := range map[string]func() error{
		"a stream too large":     func() error { return downloads.Stream(t.Context(), server.URL+"/file", 5, io.Discard) },
		"a refused stream":       func() error { return downloads.Stream(t.Context(), server.URL+"/refused", 6, io.Discard) },
		"a file too large":       func() error { _, err := downloads.Fetch(t.Context(), server.URL+"/file", 5); return err },
		"a digest too large":     func() error { _, err := downloads.Digest(t.Context(), server.URL+"/file", 5); return err },
		"a refused file":         func() error { _, err := downloads.Fetch(t.Context(), server.URL+"/refused", 6); return err },
		"a refused digest":       func() error { _, err := downloads.Digest(t.Context(), server.URL+"/refused", 6); return err },
		"an invalid address":     func() error { _, err := downloads.Fetch(t.Context(), "://", 6); return err },
		"an unreachable address": func() error { _, err := downloads.Fetch(t.Context(), "http://127.0.0.1:1/x", 6); return err },
		"a cancelled fetch": func() error {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err := downloads.Fetch(ctx, server.URL+"/file", 6)
			return err
		},
		"a fetch with no content": func() error { _, err := downloads.Fetch(t.Context(), server.URL+"/file", -1); return err },
	} {
		if err := call(); err == nil || errors.Is(err, ErrAbsent) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := downloads.Fetch(t.Context(), server.URL+"/missing", 6); !errors.Is(err, ErrAbsent) || err.Error() != "answered 404" {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := downloads.Digest(t.Context(), server.URL+"/missing", 6); !errors.Is(err, ErrAbsent) {
		t.Errorf("a missing digest: %v", err)
	}
}

// missingFiles answers a part of what a plan reads with github.ErrNotFound.
type missingFiles struct {
	recordedFiles
	compare, tree, blob bool
}

func (f missingFiles) Compare(ctx context.Context, repository, base, head string) (github.Comparison, error) {
	if f.compare {
		return github.Comparison{}, fmt.Errorf("compare commits: %w", github.ErrNotFound)
	}
	return f.recordedFiles.Compare(ctx, repository, base, head)
}

func (f missingFiles) Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error) {
	if f.tree {
		return nil, github.ErrNotFound
	}
	return f.recordedFiles.Tree(ctx, repository, commit)
}

func (f missingFiles) Blob(ctx context.Context, repository, sha string) ([]byte, error) {
	if f.blob {
		return nil, github.ErrNotFound
	}
	return f.recordedFiles.Blob(ctx, repository, sha)
}

func TestOnlyAMissingReleaseRefusesACommit(t *testing.T) {
	t.Parallel()
	without := func(release string) recordedReleases {
		releases := grypeReleases(t)
		delete(releases, release)
		return recordedReleases{releases: releases, branch: "main"}
	}
	for name, test := range map[string]struct {
		files    missingFiles
		releases recordedReleases
		refused  bool
	}{
		"the comparison":     {files: missingFiles{compare: true}, releases: without("")},
		"the tree":           {files: missingFiles{tree: true}, releases: without("")},
		"a file":             {files: missingFiles{blob: true}, releases: without("")},
		"the default branch": {releases: recordedReleases{releases: grypeReleases(t), err: github.ErrNotFound}},
		"the new release":    {releases: without("anchore/grype@v0.124.0"), refused: true},
		"the old release":    {releases: without("anchore/grype@v0.122.1"), refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test.files.recordedFiles = grypeFiles(t)
			resolver := grypeResolver(t)
			resolver.Releases = test.releases
			_, _, err := Planner{Files: test.files, Resolver: resolver}.Plan(t.Context(), grypePull())
			if !errors.Is(err, github.ErrNotFound) || Transient(err) || refusesCommit(err) != test.refused {
				t.Fatalf("err = %v, transient %v, refused %v", err, Transient(err), refusesCommit(err))
			}
		})
	}
}

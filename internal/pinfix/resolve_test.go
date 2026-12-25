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
	proposal, needed, err := planner.Plan(t.Context(), grypePull())
	if err != nil || !needed {
		t.Fatalf("needed %v, %v", needed, err)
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
	proposal, needed, err := Planner{Files: files, Resolver: grypeResolver(t)}.Plan(t.Context(), grypePull())
	if !errors.Is(err, ErrTooLarge) || needed || len(proposal.Changes) != 0 || !strings.Contains(err.Error(), "Dockerfile") {
		t.Fatalf("needed %v, proposal %+v, %v", needed, proposal, err)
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
	proposal, needed, err := Planner{Files: files, Resolver: grypeResolver(t)}.Plan(t.Context(), grypePull())
	if err != nil || !needed || len(proposal.Changes) != 1 || proposal.Changes[0].Path != "Dockerfile" {
		t.Fatalf("needed %v, proposal %+v, %v", needed, proposal, err)
	}
}

func TestPlanNothingWithoutStaleChecksums(t *testing.T) {
	t.Parallel()
	files := grypeFiles(t)
	files.files["bot"] = recorded(t, "grype-0.124.0/fixed.txt")
	if _, needed, err := (Planner{Files: files, Resolver: grypeResolver(t)}).Plan(t.Context(), grypePull()); needed || err != nil {
		t.Fatalf("needed %v, %v", needed, err)
	}
	files.err = errors.New("compare failed")
	if _, _, err := (Planner{Files: files, Resolver: grypeResolver(t)}).Plan(t.Context(), grypePull()); err == nil {
		t.Fatal("a failed comparison planned something")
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
	for name, call := range map[string]func() error{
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

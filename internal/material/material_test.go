package material_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

type fakeGitHub struct {
	files    []change.File
	releases map[string][]github.Release
	archive  []byte
	private  map[string]bool
	failures map[string]error
	calls    int
}

func (f *fakeGitHub) Public(_ context.Context, _, name string) (bool, error) {
	return !f.private[name], f.failures["public"]
}

func (f *fakeGitHub) Compare(context.Context, string, string, string) (github.Comparison, error) {
	f.calls++
	return github.Comparison{Files: f.files}, f.failures["compare"]
}

func (f *fakeGitHub) Archive(context.Context, string, string) ([]byte, error) {
	return f.archive, f.failures["archive"]
}

func (f *fakeGitHub) Releases(_ context.Context, _, upstream string) ([]github.Release, error) {
	return f.releases[upstream], f.failures["releases"]
}

func (f *fakeGitHub) Release(_ context.Context, _, _, tag string) (github.Release, error) {
	if err := f.failures["release"]; err != nil {
		return github.Release{}, err
	}
	return github.Release{Tag: tag, Body: "found by its tag"}, nil
}

func reasons(collected review.Material) string {
	var text strings.Builder
	for _, gap := range collected.Gaps {
		text.WriteString(string(gap.Section) + ": " + gap.Reason + " (" + gap.Detail + ")\n")
	}
	return text.String()
}

type fakeStore struct {
	exists  bool
	offered []bool
	added   []review.Material
	err     error
}

func (f *fakeStore) SetOffered(_ context.Context, _ store.Lease, _ facts.Subject, offered bool) (bool, error) {
	f.offered = append(f.offered, offered)
	return offered && !f.exists, f.err
}

func (f *fakeStore) AddReview(_ context.Context, _ store.Lease, _ facts.Snapshot, collected review.Material) error {
	f.added = append(f.added, collected)
	return nil
}

func pack(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	archive := tar.NewWriter(compressed)
	for name, text := range files {
		if err := archive.WriteHeader(&tar.Header{Name: "shop-1111/" + name, Typeflag: tar.TypeReg, Size: int64(len(text)), Mode: 0o600}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(archive, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return packed.Bytes()
}

func update(datasource facts.Datasource, name string) facts.Update {
	return facts.Update{Datasource: datasource, Package: name, OldVersion: "1.2.3", NewVersion: "1.2.5", OldDigest: "sha256:old"}
}

var (
	waiting = policy.Decision{Reasons: []policy.Reason{{Code: policy.Soaking}, {Code: policy.VerdictMissing}}}
	refused = policy.Decision{Reasons: []policy.Reason{{Code: policy.CheckFailed}, {Code: policy.VerdictMissing}}}
)

func collect(t *testing.T, gitHub *fakeGitHub, updates ...facts.Update) review.Material {
	t.Helper()
	if gitHub.archive == nil {
		gitHub.archive = pack(t, nil)
	}
	registry := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		text, found := map[string]string{
			"/@acme%2Fui/latest":     `{"repository": {"url": "git+https://github.com/acme/ui.git"}}`,
			"/short/latest":          `{"repository": "github:acme/ui"}`,
			"/pypi/tool/json":        `{"info": {"home_page": "https://tool.example", "project_urls": {"Source": "https://github.com/acme/tool"}}}`,
			"/api/v1/crates/cache":   `{"crate": {"repository": "https://github.com/acme/cache/tree/main/core"}}`,
			"/api/v1/crates/garbage": `garbage`,
		}[request.URL.EscapedPath()]
		if !found {
			writer.WriteHeader(http.StatusNotFound)
		}
		_, _ = io.WriteString(writer, text)
	}))
	defer registry.Close()
	reviews := &fakeStore{}
	desk := material.Desk{GitHub: gitHub, Store: reviews, HTTP: registry.Client(), Endpoints: material.Endpoints{NPM: registry.URL, PyPI: registry.URL, Crates: registry.URL}}
	if err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates}); err != nil {
		t.Fatal(err)
	}
	if len(reviews.added) != 1 {
		t.Fatalf("%d reviews were added", len(reviews.added))
	}
	return reviews.added[0]
}

func TestOnlyChangesWorthAReviewAreOffered(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		decision policy.Decision
		exists   bool
		offered  bool
		added    int
	}{
		{"needs only a verdict", waiting, false, true, 1},
		{"already offered", waiting, true, true, 0},
		{"refused by a check", refused, false, false, 0},
	} {
		gitHub, reviews := &fakeGitHub{archive: pack(t, nil)}, &fakeStore{exists: test.exists}
		desk := material.Desk{GitHub: gitHub, Store: reviews}
		if err := desk.Offer(t.Context(), store.Lease{}, test.decision, facts.Snapshot{}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(reviews.offered, []bool{test.offered}) || len(reviews.added) != test.added || gitHub.calls != test.added {
			t.Errorf("%s: offered %v, %d added, %d calls", test.name, reviews.offered, len(reviews.added), gitHub.calls)
		}
	}
}

func TestReleaseNotesBetweenTheVersions(t *testing.T) {
	t.Parallel()

	published := []github.Release{
		{Tag: "v1.3.0"}, {Tag: "v1.2.5", Body: "five\x00"}, {Tag: "v1.2.4", Body: strings.Repeat("x", 40<<10)}, {Tag: "v1.2.4-draft", Draft: true}, {Tag: "v1.2.3"}, {Tag: "nightly"},
	}
	gitHub := &fakeGitHub{releases: map[string][]github.Release{"acme/web": published}}
	found := collect(t, gitHub, update(facts.Container, "ghcr.io/acme/web"), facts.Update{Package: "indirect", Indirect: true})
	if len(found.ReleaseNotes) != 2 || found.ReleaseNotes[0].Text != "five<U+0000>" || found.ReleaseNotes[1].Version != "v1.2.4" || len(found.ReleaseNotes[1].Text) > 33<<10 {
		t.Errorf("notes = %.300v", found.ReleaseNotes)
	}
	if got := reasons(found); got != "release_notes: the notes of a release are cut (ghcr.io/acme/web v1.2.4)\n" {
		t.Errorf("gaps = %s", got)
	}
}

func TestWhereReleaseNotesComeFrom(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		update facts.Update
		source string
	}{
		{update(facts.GitHub, "acme/action"), "acme/action"},
		{update(facts.Go, "github.com/acme/lib/v2"), "acme/lib"},
		{update(facts.Container, "ghcr.io/acme/web/api"), "acme/web"},
		{update(facts.NPM, "@acme/ui"), "acme/ui"},
		{update(facts.PyPI, "tool"), "acme/tool"},
		{update(facts.Crates, "cache"), "acme/cache"},
		{update(facts.NPM, "short"), ""},
		{update(facts.NPM, "absent"), ""},
		{update(facts.Crates, "garbage"), ""},
		{update(facts.Container, "registry.example/web"), ""},
		{update(facts.Go, "example.com/lib"), ""},
		{update(facts.GitHub, "acme/.."), ""},
		{update(facts.Helm, "chart"), ""},
		{update(facts.Unrecognised, "x"), ""},
		{update("future", "x"), ""},
	} {
		gitHub := &fakeGitHub{releases: map[string][]github.Release{test.source: {{Tag: "1.2.5", Body: "notes"}}}}
		found := collect(t, gitHub, test.update)
		if got := len(found.ReleaseNotes) == 1; got != (test.source != "") || got == strings.Contains(reasons(found), "no public source") {
			t.Errorf("%s %s: notes %v, gaps %s", test.update.Datasource, test.update.Package, found.ReleaseNotes, reasons(found))
		}
	}
}

func TestOldReleaseIsFoundByItsTag(t *testing.T) {
	t.Parallel()

	if found := collect(t, &fakeGitHub{}, update(facts.GitHub, "acme/web")); len(found.ReleaseNotes) != 1 || found.ReleaseNotes[0].Text != "found by its tag" {
		t.Errorf("notes = %v", found.ReleaseNotes)
	}
	if found := collect(t, &fakeGitHub{failures: map[string]error{"release": github.ErrNotFound}}, update(facts.GitHub, "acme/web")); len(found.ReleaseNotes) != 0 || !strings.Contains(reasons(found), "no release was found") {
		t.Errorf("notes = %v, %s", found.ReleaseNotes, reasons(found))
	}
}

func TestPrivateRepositoriesAreNotRead(t *testing.T) {
	t.Parallel()

	releases := map[string][]github.Release{"acme/web": {{Tag: "1.2.5", Body: "internal roadmap"}}}
	for name, gitHub := range map[string]*fakeGitHub{
		"private": {releases: releases, private: map[string]bool{"acme/web": true}},
		"hidden":  {releases: releases, failures: map[string]error{"public": github.ErrNotFound}},
	} {
		if found := collect(t, gitHub, update(facts.GitHub, "acme/web")); len(found.ReleaseNotes) != 0 || !strings.Contains(reasons(found), "no release was found") {
			t.Errorf("%s: notes = %v, %s", name, found.ReleaseNotes, reasons(found))
		}
	}
}

func TestReleasesGitHubDidNotListAreMissed(t *testing.T) {
	t.Parallel()

	var releases []github.Release
	for index := range 100 {
		releases = append(releases, github.Release{Tag: fmt.Sprintf("1.2.%d", 200-index), Body: "x"})
	}
	newest := update(facts.GitHub, "acme/web")
	newest.NewVersion = "1.2.200"
	if found := collect(t, &fakeGitHub{releases: map[string][]github.Release{"acme/web": releases}}, newest); !strings.Contains(reasons(found), "there may be more releases") {
		t.Errorf("gaps = %s", reasons(found))
	}
}

func TestLimitsAreReported(t *testing.T) {
	t.Parallel()

	var releases []github.Release
	for index := range 30 {
		releases = append(releases, github.Release{Tag: fmt.Sprintf("1.2.%d", 34-index), Body: "x"})
	}
	many := update(facts.GitHub, "acme/web")
	many.NewVersion = "1.2.34"
	updates := []facts.Update{many}
	for index := range 20 {
		updates = append(updates, update(facts.Helm, fmt.Sprintf("chart-%d", index)))
	}
	files := map[string]string{".gitattributes": "docs export-ignore", ".gitmodules": "[submodule]", "big.yaml": strings.Repeat("image: acme/web\n", 150), "long": "acme/web" + strings.Repeat("x", 400)}
	for index := range 70 {
		files[fmt.Sprintf("deploy/%02d.yaml", index)] = strings.Repeat("image: acme/web "+strings.Repeat("y", 200)+"\n", 20)
	}
	gitHub := &fakeGitHub{
		releases: map[string][]github.Release{"acme/web": releases}, archive: pack(t, files),
		files: []change.File{{Path: "big", Patch: strings.Repeat("+x\n", 100<<10)}, {Path: "late", Patch: "+y"}, {Path: "image.png"}},
	}
	found := collect(t, gitHub, updates...)
	all := reasons(found)
	for _, want := range []string{
		"diff: a file's diff is cut (big)", "diff: a file's diff is cut (late)", "a file has no diff (image.png)", "older releases between", "too many updates to fetch release notes for all of them (chart-19",
		"a file mentions an update on more lines than are shown (big.yaml)", "more files that mention an update", "a line that mentions an update is cut (long)", "leaves files out of its archive", "submodule",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not reported in\n%s", want, all)
		}
	}
	if len(found.ReleaseNotes) != 12 || len(found.Diff[0].Patch) > 257<<10 {
		t.Errorf("%d notes, %d bytes of diff", len(found.ReleaseNotes), len(found.Diff[0].Patch))
	}
}

func TestAnOldPinIsNeverPushedOut(t *testing.T) {
	t.Parallel()

	text := strings.Repeat("image: acme/operator:1.2.5\n", 300) + "legacy: 1.2.3\n"
	large := strings.Repeat("filler\n", 200<<10) + "sha256:old"
	found := collect(t, &fakeGitHub{archive: pack(t, map[string]string{"deploy.yaml": text, "large.yaml": large})}, update(facts.Container, "ghcr.io/acme/operator"))
	for _, want := range []review.Mention{{Path: "deploy.yaml", Line: 301, Text: "legacy: 1.2.3"}, {Path: "large.yaml", Line: 200<<10 + 1, Text: "sha256:old"}} {
		if !slices.Contains(found.Mentions, want) {
			t.Errorf("%+v is not shown", want)
		}
	}
	if !strings.Contains(reasons(found), "more lines than are shown (deploy.yaml)") {
		t.Errorf("gaps = %s", reasons(found))
	}
}

func TestMentionsShowWhereAPackageIsUsed(t *testing.T) {
	t.Parallel()

	lines := "one\ntwo\n# moves together with the chart\nthree\n  image: registry.example/acme/operator:1.2.5\nfour\nfive\nsix\nseven"
	gitHub := &fakeGitHub{archive: pack(t, map[string]string{
		"deploy/operator.yaml": lines,
		"charts/values.yaml":   "tag: 1.2.3\r\n" + strings.Repeat("é", 400),
		"tests/digest_test.go": "sha256:OLD",
		"deploy/db.sops.yaml":  "operator: hunter2",
		"binary":               "operator\x00",
		"latin":                "operator \xff",
		"huge":                 strings.Repeat("x", 17<<20),
		"unrelated.md":         "nothing",
		"repeated.txt":         strings.Repeat("operator\n", 50),
	})}
	found := collect(t, gitHub, update(facts.Container, "registry.example/acme/operator"))
	perFile := map[string]int{}
	var order []string
	for _, mention := range found.Mentions {
		if perFile[mention.Path]++; perFile[mention.Path] == 1 {
			order = append(order, mention.Path)
		}
	}
	if want := []string{"charts/values.yaml", "tests/digest_test.go", "deploy/operator.yaml", "repeated.txt"}; !slices.Equal(order, want) {
		t.Errorf("files = %v, want %v", order, want)
	}
	if perFile["deploy/operator.yaml"] != 7 || perFile["repeated.txt"] != 50 || !slices.Contains(found.Mentions, review.Mention{Path: "deploy/operator.yaml", Line: 2, Text: "two"}) {
		t.Errorf("mentions = %v", perFile)
	}
	if clipped := found.Mentions[1].Text; !strings.HasSuffix(clipped, "é…") || len(clipped) > 310 {
		t.Errorf("long line = %q", clipped)
	}
	all := reasons(found)
	for _, want := range []string{"may hold secrets and is not shown (deploy/db.sops.yaml)", "is not text and is not shown (binary)", "is not text and is not shown (latin)", "too large to search (huge)"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not reported in\n%s", want, all)
		}
	}
	if strings.Contains(fmt.Sprint(found), "hunter2") {
		t.Error("a secret is shown")
	}
}

func TestBrokenArchiveIsReported(t *testing.T) {
	t.Parallel()

	whole := pack(t, map[string]string{"a": strings.Repeat("operator ", 100)})
	var junk bytes.Buffer
	compressed := gzip.NewWriter(&junk)
	_, _ = compressed.Write(bytes.Repeat([]byte("x"), 1024))
	_ = compressed.Close()
	for name, archive := range map[string][]byte{"not compressed": []byte("x"), "cut": whole[:len(whole)/2], "not a tar": junk.Bytes()} {
		if found := collect(t, &fakeGitHub{archive: archive}, update(facts.Helm, "operator")); !strings.Contains(reasons(found), "could not be read") {
			t.Errorf("%s: gaps = %s", name, reasons(found))
		}
	}
}

func TestAnArchiveThatIsTooLargeIsReported(t *testing.T) {
	t.Parallel()

	if found := collect(t, &fakeGitHub{failures: map[string]error{"archive": github.ErrIncomplete}}); reasons(found) != "mentions: the repository is too large to search ()\n" {
		t.Errorf("gaps = %s", reasons(found))
	}
}

func TestARegistryThatFailsIsAskedAgainLater(t *testing.T) {
	t.Parallel()

	registry := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusBadGateway) }))
	t.Cleanup(registry.Close)
	reviews := &fakeStore{}
	for _, address := range []string{registry.URL, "http://127.0.0.1:1", "http://[::1"} {
		desk := material.Desk{GitHub: &fakeGitHub{}, Store: reviews, HTTP: registry.Client(), Endpoints: material.Endpoints{NPM: address}}
		if err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{update(facts.NPM, "ui")}}); err == nil || len(reviews.added) != 0 {
			t.Errorf("%s: error = %v, %d added", address, err, len(reviews.added))
		}
	}
}

func TestFailuresThatStopTheCollection(t *testing.T) {
	t.Parallel()

	limited := errors.New("limited")
	for _, step := range []string{"compare", "public", "releases", "release", "archive"} {
		reviews := &fakeStore{}
		desk := material.Desk{GitHub: &fakeGitHub{archive: pack(t, nil), failures: map[string]error{step: limited}}, Store: reviews}
		err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{update(facts.GitHub, "acme/web")}})
		if !errors.Is(err, limited) || len(reviews.added) != 0 {
			t.Errorf("%s: error = %v, %d added", step, err, len(reviews.added))
		}
	}
	down := errors.New("down")
	desk := material.Desk{GitHub: &fakeGitHub{}, Store: &fakeStore{err: down}}
	if err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{}); !errors.Is(err, down) {
		t.Errorf("error = %v", err)
	}
}

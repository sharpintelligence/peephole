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
	"time"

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
	failures map[string]error
	calls    int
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
		{Tag: "v1.3.0"}, {Tag: "v1.2.5", Body: "five\x00"}, {Tag: "v1.2.4", Body: strings.Repeat("x", 20<<10)}, {Tag: "v1.2.4-draft", Draft: true}, {Tag: "v1.2.3"}, {Tag: "nightly"},
	}
	gitHub := &fakeGitHub{releases: map[string][]github.Release{"acme/web": published}}
	found := collect(t, gitHub, update(facts.Container, "ghcr.io/acme/web"), facts.Update{Package: "indirect", Indirect: true})
	if len(found.ReleaseNotes) != 2 || found.ReleaseNotes[0].Text != "five<U+0000>" || found.ReleaseNotes[1].Version != "v1.2.4" || len(found.ReleaseNotes[1].Text) > 17<<10 {
		t.Errorf("notes = %.300v", found.ReleaseNotes)
	}
	if !slices.ContainsFunc(found.Unavailable, func(note string) bool { return strings.Contains(note, "v1.2.4 were cut") }) {
		t.Errorf("unavailable = %v", found.Unavailable)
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
		if got := len(found.ReleaseNotes) == 1; got != (test.source != "") || got == (len(found.Unavailable) == 1) {
			t.Errorf("%s %s: notes %v, unavailable %v", test.update.Datasource, test.update.Package, found.ReleaseNotes, found.Unavailable)
		}
	}
}

func TestOldReleaseIsFoundByItsTag(t *testing.T) {
	t.Parallel()

	if found := collect(t, &fakeGitHub{}, update(facts.GitHub, "acme/web")); len(found.ReleaseNotes) != 1 || found.ReleaseNotes[0].Text != "found by its tag" {
		t.Errorf("notes = %v", found.ReleaseNotes)
	}
	for _, err := range []error{github.ErrNotFound, errors.New("down")} {
		if found := collect(t, &fakeGitHub{failures: map[string]error{"release": err}}, update(facts.GitHub, "acme/web")); len(found.ReleaseNotes) != 0 || len(found.Unavailable) != 1 {
			t.Errorf("%v: notes = %v, %v", err, found.ReleaseNotes, found.Unavailable)
		}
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
	files := map[string]string{}
	for index := range 70 {
		files[fmt.Sprintf("deploy/%02d.yaml", index)] = "image: acme/web"
	}
	gitHub := &fakeGitHub{
		releases: map[string][]github.Release{"acme/web": releases}, archive: pack(t, files),
		files: []change.File{{Path: "big", Patch: strings.Repeat("+x\n", 100<<10)}, {Path: "late", Patch: "+y"}},
	}
	found := collect(t, gitHub, updates...)
	all := strings.Join(found.Unavailable, "\n")
	for _, want := range []string{"cut at big", "cut at late", "newest 12 of 30", "first 20 updates", "first files that mention"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not reported in\n%s", want, all)
		}
	}
	if len(found.ReleaseNotes) != 12 || len(found.Mentions) != 60 || len(found.Diff[0].Patch) > 257<<10 {
		t.Errorf("%d notes, %d mentions, %d bytes of diff", len(found.ReleaseNotes), len(found.Mentions), len(found.Diff[0].Patch))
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
		"huge":                 strings.Repeat("operator\n", 200<<10),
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
	if want := []string{"deploy/operator.yaml", "tests/digest_test.go", "charts/values.yaml", "repeated.txt"}; !slices.Equal(order, want) {
		t.Errorf("files = %v, want %v", order, want)
	}
	if first := found.Mentions[0]; first.Line != 2 || first.Text != "two" || perFile["deploy/operator.yaml"] != 7 || perFile["repeated.txt"] != 9 {
		t.Errorf("first mention %+v, counts %v", first, perFile)
	}
	if clipped := found.Mentions[9].Text; !strings.HasSuffix(clipped, "é…") || len(clipped) > 310 {
		t.Errorf("long line = %q", clipped)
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
		if found := collect(t, &fakeGitHub{archive: archive}, update(facts.Helm, "operator")); !slices.Contains(found.Unavailable, "the files of the repository could not be searched") {
			t.Errorf("%s: unavailable = %v", name, found.Unavailable)
		}
	}
}

func TestFailuresThatStopTheCollection(t *testing.T) {
	t.Parallel()

	limited := &github.RateLimitError{Until: time.Now().Add(time.Hour)}
	for _, step := range []string{"compare", "releases", "release", "archive"} {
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

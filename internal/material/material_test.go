package material_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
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
	releases map[string]string
	extra    []string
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

func (f *fakeGitHub) Tags(_ context.Context, _, upstream, prefix string) ([]string, error) {
	var tags []string
	for _, name := range append(slices.Sorted(maps.Keys(f.releases)), f.extra...) {
		if tag, found := strings.CutPrefix(name, upstream+"@"); found && strings.HasPrefix(tag, prefix) {
			tags = append(tags, tag)
		}
	}
	return tags, f.failures["tags"]
}

func (f *fakeGitHub) Release(_ context.Context, _, upstream, tag string) (github.Release, error) {
	if err := f.failures["release"]; err != nil {
		return github.Release{}, err
	}
	body, found := f.releases[upstream+"@"+tag]
	if !found {
		return github.Release{}, github.ErrNotFound
	}
	return github.Release{Tag: tag, Body: body}, nil
}

type fakeStore struct {
	state     store.ReviewState
	offered   []bool
	added     []review.Material
	obstacles []review.Obstacle
	err       error
}

func (f *fakeStore) SetOffered(_ context.Context, _ store.Lease, _ facts.Subject, offered bool) (store.ReviewState, error) {
	f.offered = append(f.offered, offered)
	if !offered {
		return store.ReviewState{}, f.err
	}
	return f.state, f.err
}

func (f *fakeStore) AddReview(_ context.Context, _ store.Lease, _ facts.Snapshot, collected review.Material, sources string) error {
	if sources != "digest" {
		return errors.New("the sources are not recorded")
	}
	f.added = append(f.added, collected)
	return nil
}

func (f *fakeStore) AddObstacles(_ context.Context, _ store.Lease, _ facts.Snapshot, obstacles []review.Obstacle, _ string) error {
	f.obstacles = obstacles
	return nil
}

var missing = store.ReviewState{Missing: true}

const policyText = `
version: 1
update_bot: {id: 1, login: bot}
release_sources:
  - {image: docker.io/library/nginx, repository: nginx/nginx, image_tag: "{version}-alpine*", release_tag: "release-{version}"}
  - {image: quay.io/acme/web, repository: acme/web}
`

func newDesk(t *testing.T, gitHub *fakeGitHub, reviews *fakeStore) *material.Desk {
	t.Helper()
	rules, err := policy.Parse([]byte(policyText))
	if err != nil {
		t.Fatal(err)
	}
	if gitHub.archive == nil {
		gitHub.archive = pack(t, nil)
	}
	return &material.Desk{GitHub: gitHub, Store: reviews, Policy: rules, Sources: "digest"}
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

func image(name, from, to string) facts.Update {
	return facts.Update{Datasource: facts.Container, Package: name, OldVersion: from, NewVersion: to, OldDigest: "sha256:old"}
}

var (
	waiting = policy.Decision{Reasons: []policy.Reason{{Code: policy.Soaking}, {Code: policy.VerdictMissing}}}
	refused = policy.Decision{Reasons: []policy.Reason{{Code: policy.CheckFailed}, {Code: policy.VerdictMissing}}}
)

// result is what the desk made of a change: the material, or the obstacles.
type result struct {
	review.Material
	obstacles string
	decision  policy.Decision
}

func collect(t *testing.T, gitHub *fakeGitHub, updates ...facts.Update) result {
	t.Helper()
	reviews := &fakeStore{state: missing}
	decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates})
	if err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, obstacle := range reviews.obstacles {
		details = append(details, obstacle.Detail)
	}
	found := result{obstacles: strings.Join(details, "\n"), decision: decision}
	if len(reviews.added) == 1 {
		found.Material = reviews.added[0]
	}
	if complete := len(reviews.obstacles) == 0; complete != (len(reviews.added) == 1) || complete == (decision.Outcome == policy.NeedsPerson) {
		t.Errorf("%d reviews and %d obstacles, outcome %q", len(reviews.added), len(reviews.obstacles), decision.Outcome)
	}
	return found
}

func TestOnlyChangesWorthAReviewAreOffered(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name     string
		decision policy.Decision
		state    store.ReviewState
		offered  bool
		added    int
		person   bool
	}{
		{"needs only a verdict", waiting, missing, true, 1, false},
		{"already offered", waiting, store.ReviewState{}, true, 0, false},
		{"known to be impossible", waiting, store.ReviewState{Obstacles: []review.Obstacle{{Kind: review.IncompleteMaterial, Detail: "no notes"}}}, true, 0, true},
		{"refused by a check", refused, missing, false, 0, false},
	} {
		gitHub, reviews := &fakeGitHub{}, &fakeStore{state: test.state}
		decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, test.decision, facts.Snapshot{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(reviews.offered, []bool{test.offered}) || len(reviews.added) != test.added || gitHub.calls != test.added || (decision.Outcome == policy.NeedsPerson) != test.person {
			t.Errorf("%s: offered %v, %d added, %d calls, %+v", test.name, reviews.offered, len(reviews.added), gitHub.calls, decision)
		}
	}
}

func TestMappedImageHasEveryReleaseInBetween(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: map[string]string{
		"nginx/nginx@release-1.29.1": "old", "nginx/nginx@release-1.29.2": "two\x00", "nginx/nginx@release-1.29.10": "ten", "nginx/nginx@release-1.29.11": "later", "nginx/nginx@1.29.3": "another scheme",
	}, extra: []string{"nginx/nginx@release-1.29.9-rc1"}}
	found := collect(t, gitHub, image("nginx", "1.29.1-alpine", "1.29.10-alpine3.22"))
	if found.obstacles != "" || len(found.ReleaseNotes) != 2 || found.ReleaseNotes[0].Text != "ten" || found.ReleaseNotes[1].Text != "two<U+0000>" {
		t.Errorf("notes = %+v, obstacles %q", found.ReleaseNotes, found.obstacles)
	}
}

func TestReleaseNotesThatCannotBeComplete(t *testing.T) {
	t.Parallel()

	web := func(from, to string) facts.Update { return image("quay.io/acme/web", from, to) }
	good := map[string]string{"acme/web@v1.2.5": "five"}
	many := map[string]string{}
	for patch := range 20 {
		many[fmt.Sprintf("acme/web@v1.2.%d", patch)] = "x"
	}
	for name, test := range map[string]struct {
		update facts.Update
		gitHub *fakeGitHub
		want   string
	}{
		"no mapping":            {image("docker.io/acme/other", "1.2.4", "1.2.5"), &fakeGitHub{releases: good}, "no repository is known"},
		"a chart repository":    {facts.Update{Datasource: facts.Helm, Package: "web", OldVersion: "1.2.4", NewVersion: "1.2.5"}, &fakeGitHub{}, "no repository is known"},
		"bad name on ghcr":      {image("ghcr.io/acme", "1.2.4", "1.2.5"), &fakeGitHub{}, "no repository is known"},
		"no release":            {web("1.2.4", "1.2.5"), &fakeGitHub{extra: []string{"acme/web@v1.2.5"}}, "no release for the new version"},
		"no tag":                {web("1.2.4", "1.2.5"), &fakeGitHub{}, "no release for the new version"},
		"release missing":       {web("1.2.3", "1.2.5"), &fakeGitHub{releases: good, extra: []string{"acme/web@v1.2.4"}}, "has a tag and no release (quay.io/acme/web 1.2.4)"},
		"list is cut":           {web("1.2.4", "1.2.5"), &fakeGitHub{releases: good, failures: map[string]error{"tags": github.ErrIncomplete}}, "too many tags"},
		"too many releases":     {web("1.2.1", "1.2.19"), &fakeGitHub{releases: many}, "too many releases"},
		"notes are cut":         {web("1.2.4", "1.2.5"), &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": strings.Repeat("x", 40<<10)}}, "the notes of a release are cut"},
		"notes are empty":       {web("1.2.4", "1.2.5"), &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": " "}}, "a release has no notes"},
		"tag of another form":   {image("nginx", "1.29.1-alpine", "1.29.2"), &fakeGitHub{}, "cannot be read from an image tag"},
		"old version unknown":   {web("", "1.2.5"), &fakeGitHub{releases: good}, "cannot be read from an image tag"},
		"repository private":    {web("1.2.4", "1.2.5"), &fakeGitHub{releases: good, private: map[string]bool{"acme/web": true}}, "not public"},
		"repository hidden":     {web("1.2.4", "1.2.5"), &fakeGitHub{releases: good, failures: map[string]error{"public": github.ErrNotFound}}, "not public"},
		"moving tag":            {web("1.1", "1.2"), &fakeGitHub{releases: map[string]string{"acme/web@v1.2": "x", "acme/web@v1.2.5": "five"}}, "may follow later releases"},
		"digest of latest":      {web("latest", "latest"), &fakeGitHub{releases: good}, "cannot be read from an image tag"},
		"digest of moving tag":  {web("1.2", "1.2"), &fakeGitHub{releases: map[string]string{"acme/web@v1.2": "x", "acme/web@v1.2.5": "five"}}, "may follow later releases"},
		"digest, no such tag":   {web("1.2", "1.2"), &fakeGitHub{}, "no release for the new version"},
		"digest without source": {image("docker.io/library/debian", "13", "13"), &fakeGitHub{}, "no repository is known"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := collect(t, test.gitHub, test.update)
			if !strings.Contains(found.obstacles, "the release notes: ") || !strings.Contains(found.obstacles, test.want) {
				t.Errorf("obstacles = %q, want %q", found.obstacles, test.want)
			}
			if last := found.decision.Reasons[len(found.decision.Reasons)-1]; last.Code != policy.ReviewImpossible || last.Outcome != policy.NeedsPerson {
				t.Errorf("reason = %+v", last)
			}
		})
	}
}

func answered(collected review.Material, question review.Question) bool {
	return slices.ContainsFunc(collected.Findings, func(finding review.Finding) bool { return finding.Question == question && finding.Answer == review.No })
}

func TestADigestOfTheSameVersionHasNoNewRelease(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		update facts.Update
		notes  int
	}{
		{image("docker.io/library/python", "3.14.2-slim", "3.14.2-slim"), 0},
		{image("quay.io/acme/web", "v1.2.5", "v1.2.5"), 0},
		{image("quay.io/acme/web", "1.7", "1.7"), 1},
	} {
		found := collect(t, &fakeGitHub{releases: map[string]string{"acme/web@v1.7": "seven"}}, test.update)
		if found.obstacles != "" || len(found.Gaps) != 0 || len(found.ReleaseNotes) != test.notes || !answered(found.Material, review.Migrations) || !answered(found.Material, review.BreakingChanges) {
			t.Errorf("%s: findings %+v, obstacles %q", test.update.Package, found.Findings, found.obstacles)
		}
	}
}

func TestImagesOnGitHubNeedNoMapping(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: map[string]string{"acme/web@2.0.0": "two"}}
	if found := collect(t, gitHub, image("ghcr.io/acme/web/api", "1.2.4", "2.0.0")); found.obstacles != "" || len(found.ReleaseNotes) != 1 {
		t.Errorf("notes %v, obstacles %q", found.ReleaseNotes, found.obstacles)
	}
}

func TestLimitsAreReported(t *testing.T) {
	t.Parallel()

	var updates []facts.Update
	for index := range 21 {
		updates = append(updates, image(fmt.Sprintf("quay.io/acme/web-%d", index), "1.2.4", "1.2.5"))
	}
	updates = append(updates, image("ghcr.io/acme/web", "1.2.4", "1.2.5"))
	files := map[string]string{".gitattributes": "docs export-ignore", ".gitmodules": "[submodule]", "big.yaml": strings.Repeat("image: acme/web\n", 150), "long": "acme/web" + strings.Repeat("x", 400)}
	for index := range 70 {
		files[fmt.Sprintf("deploy/%02d.yaml", index)] = strings.Repeat("image: acme/web "+strings.Repeat("y", 200)+"\n", 20)
	}
	gitHub := &fakeGitHub{
		archive: pack(t, files),
		files:   []change.File{{Path: "big", Patch: strings.Repeat("+x\n", 100<<10)}, {Path: "late", Patch: "+y"}, {Path: "image.png"}},
	}
	found := collect(t, gitHub, updates...)
	for _, want := range []string{
		"the diff: a file's diff is cut (big)", "the diff: a file's diff is cut (late)", "a file has no diff (image.png)", "too many updates to fetch release notes for all of them (quay.io/acme/web-20",
		"a file mentions an update on more lines than are shown (big.yaml)", "more files that mention an update", "a line that mentions an update is cut (long)", "leaves files out of its archive", "submodule",
	} {
		if !strings.Contains(found.obstacles, want) {
			t.Errorf("%q is not reported in\n%s", want, found.obstacles)
		}
	}
}

func operator(gitHub *fakeGitHub) (*fakeGitHub, facts.Update) {
	gitHub.releases = map[string]string{"acme/operator@v1.2.5": "five"}
	return gitHub, image("ghcr.io/acme/operator", "1.2.4", "1.2.5")
}

func TestAnOldPinIsNeverPushedOut(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{
		"deploy.yaml": strings.Repeat("image: acme/operator:1.2.5\n", 99) + "legacy: 1.2.4\n",
		"large.yaml":  strings.Repeat("filler\n", 200<<10) + "version 1.2.4",
	})})
	found := collect(t, gitHub, update)
	if found.obstacles != "" || found.Mentions[0].Path != "deploy.yaml" {
		t.Errorf("obstacles = %q", found.obstacles)
	}
	for _, want := range []review.Mention{{Path: "deploy.yaml", Line: 100, Text: "legacy: 1.2.4"}, {Path: "large.yaml", Line: 200<<10 + 1, Text: "version 1.2.4"}} {
		if !slices.Contains(found.Mentions, want) {
			t.Errorf("%+v is not shown", want)
		}
	}
}

func TestMentionsShowWhereAPackageIsUsed(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{
		"deploy/operator.yaml": "one\ntwo\n# moves together with the chart\nthree\n  image: ghcr.io/acme/operator:1.2.5\nfour\nfive\nsix\nseven",
		"charts/values.yaml":   "tag: 1.2.4\r\n" + strings.Repeat("é", 400),
		"tests/digest_test.go": "sha256:OLD",
		"unrelated.md":         "nothing",
		"unrelated":            "\x00",
		"repeated.txt":         strings.Repeat("operator\n", 50),
	})})
	found := collect(t, gitHub, update)
	perFile := map[string]int{}
	var order []string
	for _, mention := range found.Mentions {
		if perFile[mention.Path]++; perFile[mention.Path] == 1 {
			order = append(order, mention.Path)
		}
	}
	if want := []string{"charts/values.yaml", "tests/digest_test.go", "deploy/operator.yaml", "repeated.txt"}; !slices.Equal(order, want) {
		t.Fatalf("files = %v, want %v, obstacles %q", order, want, found.obstacles)
	}
	if perFile["deploy/operator.yaml"] != 7 || perFile["repeated.txt"] != 50 || !slices.Contains(found.Mentions, review.Mention{Path: "deploy/operator.yaml", Line: 2, Text: "two"}) {
		t.Errorf("mentions = %v", perFile)
	}
	if clipped := found.Mentions[1].Text; !strings.HasSuffix(clipped, "é…") || len(clipped) > 310 {
		t.Errorf("long line = %q", clipped)
	}
}

func TestFilesThatCannotBeShownAreObstacles(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{
		"deploy/db.sops.yaml": "operator: hunter2", "binary": "operator\x00", "latin": "operator \xff", "huge": strings.Repeat("x", 17<<20),
	})})
	found := collect(t, gitHub, update)
	for _, want := range []string{"may hold secrets and is not shown (deploy/db.sops.yaml)", "is not text and is not shown (binary)", "is not text and is not shown (latin)", "too large to search (huge)"} {
		if !strings.Contains(found.obstacles, want) {
			t.Errorf("%q is not reported in\n%s", want, found.obstacles)
		}
	}
	if strings.Contains(fmt.Sprint(found), "hunter2") {
		t.Error("a secret is shown")
	}
}

func TestAnUnusableArchiveIsAnObstacle(t *testing.T) {
	t.Parallel()

	whole := pack(t, map[string]string{"a": strings.Repeat("operator ", 100)})
	var junk bytes.Buffer
	compressed := gzip.NewWriter(&junk)
	_, _ = compressed.Write(bytes.Repeat([]byte("x"), 1024))
	_ = compressed.Close()
	for name, archive := range map[string][]byte{"not compressed": []byte("x"), "cut": whole[:len(whole)/2], "not a tar": junk.Bytes()} {
		if found := collect(t, &fakeGitHub{archive: archive}); !strings.Contains(found.obstacles, "could not be read") {
			t.Errorf("%s: obstacles = %q", name, found.obstacles)
		}
	}
	if found := collect(t, &fakeGitHub{failures: map[string]error{"archive": github.ErrIncomplete}}); found.obstacles != "the repository lines: the repository is too large to search" {
		t.Errorf("obstacles = %q", found.obstacles)
	}
}

func TestAFailureIsTriedAgainLater(t *testing.T) {
	t.Parallel()

	down := errors.New("down")
	for _, step := range []string{"compare", "public", "tags", "release", "archive"} {
		reviews := &fakeStore{state: missing}
		gitHub, update := operator(&fakeGitHub{failures: map[string]error{step: down}})
		gitHub.extra = []string{"acme/operator@v1.2.5"}
		decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: []facts.Update{update}})
		if !errors.Is(err, down) || len(reviews.added) != 0 || len(reviews.obstacles) != 0 || len(decision.Reasons) != len(waiting.Reasons) {
			t.Errorf("%s: error = %v, %d added, obstacles %v", step, err, len(reviews.added), reviews.obstacles)
		}
	}
	if _, err := newDesk(t, &fakeGitHub{}, &fakeStore{err: down}).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{}); !errors.Is(err, down) {
		t.Errorf("error = %v", err)
	}
}

func TestCodeLooksForWhatWasLeftBehind(t *testing.T) {
	t.Parallel()

	update := image("ghcr.io/acme/operator", "1.2.4", "1.2.5")
	update.OldDigest, update.NewDigest = "sha256:aaaa", "sha256:bbbb"
	digestOnly := update
	digestOnly.NewVersion = "1.2.4"
	retagged := update
	retagged.OldDigest = retagged.NewDigest
	const pin = "image: ghcr.io/acme/operator:1.2.5@sha256:bbbb"
	diff := []change.File{{Path: "deploy.yaml", Patch: "@@ -1,3 +1,3 @@\n kind: Pod\n-image: ghcr.io/acme/operator:1.2.4@sha256:aaaa\n+" + pin + "\n name: x"}}
	for name, test := range map[string]struct {
		update   facts.Update
		pinned   string
		files    map[string]string
		obstacle string
		asked    bool
	}{
		"nothing else":             {update, pin, nil, "", false},
		"old digest":               {update, pin, map[string]string{"old.yaml": "x\ndigest: sha256:aaaa"}, "old.yaml:2 still has the old content of ghcr.io/acme/operator", true},
		"old tag":                  {update, pin, map[string]string{"old.yaml": "ghcr.io/acme/operator:1.2.4"}, "old.yaml:1 still has", true},
		"longer tag":               {update, pin, map[string]string{"other.yaml": "ghcr.io/acme/operator:1.2.4-debug"}, "", true},
		"other image":              {update, pin, map[string]string{"other.yaml": "my-ghcr.io/acme/operator:1.2.4"}, "", true},
		"chart of the project":     {update, pin, map[string]string{"chart.yaml": "chart: operator\nversion: 0.9.0"}, "", true},
		"old version in a test":    {update, pin, map[string]string{"test.py": "assert version == '1.2.4'"}, "", true},
		"comment in the same file": {update, pin + "\nname: x\n\n\n\n\n\n# keep in step with the chart", nil, "", true},
		"new digest of a version":  {digestOnly, strings.ReplaceAll(pin, "1.2.5", "1.2.4"), nil, "", false},
		"same digest, new tag":     {retagged, pin, nil, "", false},
		"short name":               {image("ghcr.io/acme/web", "1.2.4", "1.2.5"), pin, nil, "", true},
		"short version":            {image("ghcr.io/acme/operator", "1.4", "1.5"), pin, nil, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{"deploy.yaml": "kind: Pod\n" + test.pinned, "README.md": "# unrelated"}
			maps.Copy(files, test.files)
			gitHub := &fakeGitHub{archive: pack(t, files), files: slices.Clone(diff), releases: map[string]string{
				"acme/operator@v1.2.5": "five", "acme/operator@v1.5": "five", "acme/web@v1.2.5": "five",
			}}
			if test.pinned != pin {
				gitHub.files[0].Patch = strings.ReplaceAll(diff[0].Patch, "1.2.5", "1.2.4")
			}
			found := collect(t, gitHub, test.update)
			if !strings.Contains(found.obstacles, test.obstacle) || (test.obstacle == "") != (found.obstacles == "") {
				t.Fatalf("obstacles = %q, want %q", found.obstacles, test.obstacle)
			}
			if test.obstacle != "" {
				if last := found.decision.Reasons[len(found.decision.Reasons)-1]; last.Code != policy.PinLeftBehind {
					t.Errorf("reason = %+v", last)
				}
				return
			}
			if asked := !answered(found.Material, review.CompanionPins); asked != test.asked {
				t.Errorf("asked = %t, want %t; mentions %+v", asked, test.asked, found.Mentions)
			}
		})
	}
}

func TestMixedUpdatesAreStillAskedAbout(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": "five"}}
	found := collect(t, gitHub, image("quay.io/acme/web", "1.2.4", "1.2.5"), image("docker.io/library/python", "3.14.2", "3.14.2"))
	if found.obstacles != "" || len(found.Findings) != 2 || answered(found.Material, review.Migrations) || found.Findings[0].Detail != "docker.io/library/python 3.14.2" {
		t.Errorf("findings = %+v, obstacles %q", found.Findings, found.obstacles)
	}
}

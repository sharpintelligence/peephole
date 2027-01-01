package material_test

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha1" //nolint:gosec // git names its objects this way
	"encoding/hex"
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

// publisherNumber is the number of every repository, unless a test gives another.
const publisherNumber = 7

type fakeGitHub struct {
	number   int64
	files    []change.File
	releases map[string]string
	extra    []string
	objects  map[string]string
	contents map[string]string
	archive  []byte
	private  map[string]bool
	renamed  map[string]string
	asked    []string
	failures map[string]error
	calls    int
	base     string
	archives int
	blobs    int
	commits  map[string]map[string]string
	start    string
	merges   bool
	length   int
	wrong    bool
	reads    []string
	forge    material.Forge
}

func (f *fakeGitHub) BranchHead(context.Context, string, string) (string, error) {
	return f.base, f.failures["branch"]
}

// filesAt has every commit hold the files of the archive, unless commits names it.
func (f *fakeGitHub) filesAt(commit string) map[string]string {
	if files, named := f.commits[commit]; named {
		return files
	}
	files := map[string]string{}
	unpacked, err := gzip.NewReader(bytes.NewReader(f.archive))
	if err != nil {
		return files
	}
	for archive := tar.NewReader(unpacked); ; {
		header, err := archive.Next()
		if err != nil {
			return files
		}
		content, err := io.ReadAll(archive)
		if err != nil {
			return files
		}
		files[strings.TrimPrefix(header.Name, "shop-1111/")] = string(content)
	}
}

func objectOf(content string) string {
	sum := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(content), content)) //nolint:gosec // git names its objects this way
	return hex.EncodeToString(sum[:])
}

func (f *fakeGitHub) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	var entries []github.TreeEntry
	for path, content := range f.filesAt(commit) {
		entry := github.TreeEntry{Path: path, Mode: github.ModeFile, SHA: objectOf(content), Size: int64(len(content))}
		if mode, text, found := strings.Cut(content, "|"); found && len(mode) == len(github.ModeFile) {
			entry.Mode, entry.SHA, entry.Size = mode, objectOf(text), int64(len(text))
		}
		entries = append(entries, entry)
	}
	return entries, f.failures["tree"]
}

func (f *fakeGitHub) Blob(_ context.Context, _, object string) ([]byte, error) {
	f.blobs++
	for _, commit := range append(slices.Collect(maps.Keys(f.commits)), f.base) {
		for _, content := range f.filesAt(commit) {
			if objectOf(content) == object {
				if f.wrong {
					content = ""
				}
				return []byte(content), f.failures["blob"]
			}
		}
	}
	return nil, errors.Join(f.failures["blob"], github.ErrNotFound)
}

func (f *fakeGitHub) Repository(_ context.Context, _, name string) (github.Repository, error) {
	f.asked = append(f.asked, name)
	return github.Repository{ID: cmp.Or(f.number, int64(publisherNumber)), FullName: cmp.Or(f.renamed[name], name), Public: !f.private[name]}, f.failures["public"]
}

func (f *fakeGitHub) Compare(context.Context, string, string, string) (github.Comparison, error) {
	f.calls++
	return github.Comparison{Files: f.files, MergeBase: f.start, Linear: !f.merges, Commits: make([]facts.Commit, max(1, f.length))}, f.failures["compare"]
}

func (f *fakeGitHub) Archive(_ context.Context, _, commit string) ([]byte, error) {
	if commit != f.base {
		return nil, errors.New("the files are not those of the base branch")
	}
	f.archives++
	return f.archive, f.failures["archive"]
}

func (f *fakeGitHub) Tags(_ context.Context, _, upstream, prefix string) ([]github.Tag, error) {
	f.reads = append(f.reads, "tags "+upstream+" "+prefix)
	var tags []github.Tag
	for _, name := range append(slices.Sorted(maps.Keys(f.releases)), f.extra...) {
		if tag, found := strings.CutPrefix(name, upstream+"@"); found && strings.HasPrefix(tag, prefix) {
			tags = append(tags, github.Tag{Name: tag, Object: cmp.Or(f.objects[name], "first")})
		}
	}
	return tags, f.failures["tags"]
}

func (f *fakeGitHub) Release(_ context.Context, _, upstream, tag string) (github.Release, error) {
	f.reads = append(f.reads, "release "+upstream+" "+tag)
	if err := f.failures["release"]; err != nil {
		return github.Release{}, err
	}
	body, found := f.releases[upstream+"@"+tag]
	if !found {
		return github.Release{}, github.ErrNotFound
	}
	return github.Release{Tag: tag, Body: body}, nil
}

// File answers from contents by "owner/name@object:path".
func (f *fakeGitHub) File(_ context.Context, _, upstream, object, path string) (github.File, error) {
	f.reads = append(f.reads, "file "+upstream+" "+object+" "+path)
	if err := cmp.Or(f.failures["file "+object], f.failures["file"]); err != nil {
		return github.File{}, err
	}
	content, found := f.contents[upstream+"@"+object+":"+path]
	if !found {
		return github.File{}, github.ErrNotFound
	}
	return github.File{Content: []byte(content), URL: "https://github.com/" + upstream + "/blob/" + object + "/" + path}, nil
}

type fakeStore struct {
	state     store.ReviewState
	offered   []bool
	added     []review.Material
	obstacles []review.Obstacle
	err       error

	voided     int
	confirmErr error

	proofs      []store.TagProof
	rememberErr error
	recallErr   error
}

func (f *fakeStore) RememberTag(_ context.Context, proof store.TagProof) error {
	if !slices.ContainsFunc(f.proofs, func(known store.TagProof) bool { return known.Repository == proof.Repository && known.Tag == proof.Tag }) {
		f.proofs = append(f.proofs, proof)
	}
	return f.rememberErr
}

func (f *fakeStore) RememberedTags(_ context.Context, repository string) ([]store.TagProof, error) {
	var found []store.TagProof
	for _, proof := range f.proofs {
		if proof.Repository == repository {
			found = append(found, proof)
		}
	}
	return found, f.recallErr
}

func (f *fakeStore) SetOffered(_ context.Context, _ store.Lease, _ facts.Subject, offered bool) (store.ReviewState, error) {
	f.offered = append(f.offered, offered)
	if f.state.ReviewID == 0 && !offered {
		return store.ReviewState{}, f.err
	}
	return f.state, f.err
}

func (f *fakeStore) AddReview(_ context.Context, _ store.Lease, _ facts.Snapshot, prepared store.Prepared) error {
	if prepared.Sources != "digest" {
		return errors.New("the sources are not recorded")
	}
	f.added = append(f.added, prepared.Material)
	f.state = store.ReviewState{ReviewID: 1, Search: prepared.Search, BaseSHA: prepared.BaseSHA}
	return nil
}

func (f *fakeStore) ConfirmSearch(_ context.Context, _ store.Lease, _ int64, baseSHA string) error {
	f.state.BaseSHA = baseSHA
	return f.confirmErr
}

func (f *fakeStore) VoidReview(context.Context, store.Lease, int64) error {
	f.state = missing
	f.voided++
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
tool_inputs:
  - {action: acme/setup-tool, input: tool-version, repository: acme/tool}
  - {action: acme/setup-cli, input: version, repository: acme/cli, release_tag: "cli/v{version}"}
release_sources:
  - {image: docker.io/library/nginx, repository: nginx/nginx, image_tag: "{version}-alpine*", release_tag: "release-{version}"}
  - {image: quay.io/acme/web, repository: acme/web}
  - {image: quay.io/acme/open, repository: acme/web, image_tag: "{version}*", release_tag: "v{version}"}
  - {image: quay.io/acme/nightly, repository: acme/web, image_tag: "nightly-{version}", release_tag: "v{version}"}
  - {image: docker.io/library/gcc, repository: acme/compiler}
  - {image: docker.io/library/golang, repository: golang/go, image_tag: "{version}-alpine*", release_tag: "go{version}"}
  - {image: docker.io/library/postgres, repository: postgres/postgres, image_tag: "{version}-alpine", release_tag: "REL_{version_}"}
  - {image: quay.io/acme/forged, repository: acme/web, forgejo: codeberg.org}
module_sources:
  - {module: go.acme.example/lib, repository: acme/lib}
  - {module: go.acme.example/lib/joint, repository: acme/lib, release_tag: "v{version}"}
  - {module: go.acme.example/named, repository: acme/lib, release_tag: "release-{version}"}
package_sources:
  - {package: acme-example-glob, repository: acme/lib}
  - {package: Acme.Example_Named, repository: acme/lib, release_tag: "named-{version}"}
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
	return &material.Desk{GitHub: gitHub, Forge: gitHub.forge, Store: reviews, Policy: rules, Sources: "digest", GitHubCom: true}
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

// plainScan is the result for images whose contents did not change.
func plainScan(updates []facts.Update) *facts.AdvisoryReport {
	report := &facts.AdvisoryReport{}
	for _, update := range updates {
		report.Updates = append(report.Updates, facts.UpdateAdvisories{Update: update.Key()})
	}
	return report
}

func collect(t *testing.T, gitHub *fakeGitHub, updates ...facts.Update) result {
	t.Helper()
	return collectInto(t, &fakeStore{state: missing}, gitHub, updates...)
}

func collectInto(t *testing.T, reviews *fakeStore, gitHub *fakeGitHub, updates ...facts.Update) result {
	t.Helper()
	var files []string
	for _, file := range gitHub.files {
		files = append(files, file.Path)
	}
	decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Files: files, Advisories: plainScan(updates)})
	if err != nil {
		t.Fatal(err)
	}
	return resultOf(t, reviews, decision)
}

func resultOf(t *testing.T, reviews *fakeStore, decision policy.Decision) result {
	t.Helper()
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
		gitHub, update := operator(&fakeGitHub{})
		reviews := &fakeStore{state: test.state}
		decision, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, test.decision, facts.Snapshot{Updates: []facts.Update{update}})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(reviews.offered, []bool{test.offered}) || len(reviews.added) != test.added || gitHub.calls != 2*test.added || (decision.Outcome == policy.NeedsPerson) != test.person {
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

func TestTwoLongReleasesAreReviewedOneByOne(t *testing.T) {
	t.Parallel()

	line := "- Fix a rule ([#31156](https://github.com/acme/web/pull/31156))\n"
	five, six := strings.Repeat(line, 620), strings.Repeat(line, 560)
	gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": five, "acme/web@v1.2.6": six}}
	found := collect(t, gitHub, image("quay.io/acme/web", "1.2.4", "1.2.6"))
	if found.obstacles != "" || len(found.ReleaseNotes) != 2 || found.ReleaseNotes[0].Text != six || found.ReleaseNotes[1].Text != five {
		t.Errorf("obstacles %q with %d notes", found.obstacles, len(found.ReleaseNotes))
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
		"no mapping":          {image("docker.io/acme/other", "1.2.4", "1.2.5"), &fakeGitHub{releases: good}, "no repository is known"},
		"a chart repository":  {facts.Update{Datasource: facts.Helm, Package: "web", OldVersion: "1.2.4", NewVersion: "1.2.5"}, &fakeGitHub{}, "no repository is known"},
		"bad name on ghcr":    {image("ghcr.io/acme", "1.2.4", "1.2.5"), &fakeGitHub{}, "no repository is known"},
		"no release":          {web("1.2.4", "1.2.5"), &fakeGitHub{extra: []string{"acme/web@v1.2.5"}}, "no release for the new version"},
		"no tag":              {web("1.2.4", "1.2.5"), &fakeGitHub{}, "no release for the new version"},
		"release missing":     {web("1.2.3", "1.2.5"), &fakeGitHub{releases: good, extra: []string{"acme/web@v1.2.4"}}, "has a tag and no release (quay.io/acme/web 1.2.4)"},
		"list is cut":         {web("1.2.4", "1.2.5"), &fakeGitHub{releases: good, failures: map[string]error{"tags": github.ErrIncomplete}}, "too many tags"},
		"too many releases":   {web("1.2.1", "1.2.19"), &fakeGitHub{releases: many}, "too many releases"},
		"notes are cut":       {web("1.2.4", "1.2.5"), &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": strings.Repeat("x", 45<<10)}}, "the notes of a release are cut"},
		"notes are empty":     {web("1.2.4", "1.2.5"), &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": " "}}, "a release has no notes"},
		"tag of another form": {image("nginx", "1.29.1-alpine", "1.29.2"), &fakeGitHub{}, "cannot be read from an image tag"},
		"old version unknown": {web("", "1.2.5"), &fakeGitHub{releases: good}, "cannot be read from an image tag"},
		"repository private":  {web("1.2.4", "1.2.5"), &fakeGitHub{releases: good, private: map[string]bool{"acme/web": true}}, "not public"},
		"repository hidden":   {web("1.2.4", "1.2.5"), &fakeGitHub{releases: good, failures: map[string]error{"public": github.ErrNotFound}}, "not public"},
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

func TestAChangeWithoutARecognisedUpdateLacksReleaseNotes(t *testing.T) {
	t.Parallel()

	const gap = "the release notes: no update is recognised in this change, so it is not known which releases it brings"
	for name, file := range map[string]change.File{
		"a lock file": {Path: "package-lock.json", Patch: "-\"version\": \"2.3.0\"\n+\"version\": \"2.4.0\""},
		"a variable":  {Path: "versions.env", Patch: "-WEB_VERSION=1.2.4\n+WEB_VERSION=1.2.5"},
	} {
		gitHub := &fakeGitHub{files: []change.File{file}}
		if found := collect(t, gitHub); found.obstacles != gap {
			t.Errorf("%s: obstacles = %q", name, found.obstacles)
		}
		prepared, err := newDesk(t, gitHub, &fakeStore{}).Prepare(t.Context(), facts.Snapshot{Files: []string{file.Path}})
		if err != nil || len(prepared.Bundles) != 1 {
			t.Fatalf("%s: %d bundles, %v", name, len(prepared.Bundles), err)
		}
		for _, prompt := range prepared.Bundles[0].Questions {
			needsNotes := prompt.Question != review.CompanionPins
			if slices.Contains(prompt.Incomplete, gap) != needsNotes || strings.Contains(prompt.Text, "Nothing is known to be missing") == needsNotes {
				t.Errorf("%s: %s is incomplete for %q:\n%s", name, prompt.Question, prompt.Incomplete, prompt.Text)
			}
		}
	}
}

func answered(collected review.Material, question review.Question) bool {
	return slices.ContainsFunc(collected.Findings, func(finding review.Finding) bool { return finding.Question == question && finding.Answer == review.No })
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
	files := map[string]string{".gitattributes": "docs export-ignore", ".gitmodules": "[submodule]", "big.yaml": strings.Repeat("image: acme/web\n", 400), "long": strings.Repeat("acme/web"+strings.Repeat("x", 1200), 50)}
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
		"a file mentions an update on more lines than are shown (big.yaml)", "more files that mention an update", "a line that has to be read is too long to show (long)", "leaves files out of its archive", "submodule",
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
		"charts/values.yaml":   "tag: 1.2.4\r\n" + strings.Repeat("é", 800),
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
	if perFile["deploy/operator.yaml"] != 9 || perFile["repeated.txt"] != 50 || !slices.Contains(found.Mentions, review.Mention{Path: "deploy/operator.yaml", Line: 2, Text: "two"}) {
		t.Errorf("mentions = %v", perFile)
	}
	if clipped := found.Mentions[1].Text; !strings.HasSuffix(clipped, "é…") || len(clipped) > 1010 {
		t.Errorf("long line = %q", clipped)
	}
}

func TestFilesThatCannotBeShownAreObstacles(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"binary": "acme/operator\x00", "latin": "acme/operator \xff", "huge": strings.Repeat("x", 17<<20)})})
	found := collect(t, gitHub, update)
	for _, want := range []string{"is not text and is not shown (binary)", "is not text and is not shown (latin)", "too large to search (huge)"} {
		if !strings.Contains(found.obstacles, want) {
			t.Errorf("%q is not reported in\n%s", want, found.obstacles)
		}
	}
}

func TestOnlyTheContentOfAFileSaysThatItIsEncrypted(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{
		"deploy/db.sops.yaml": "image: acme/operator:1.2.5\npassword: ENC[AES256_GCM,data:x]", "deploy/plain.sops.yaml": "image: acme/operator:1.2.5 # plain", ".env": "IMAGE=acme/operator:1.2.5",
		"deploy/other.sops.yaml": "a: ENC[AES256_GCM,data:x]",
	})})
	found := collect(t, gitHub, update)
	if found.obstacles != "" {
		t.Errorf("obstacles = %q", found.obstacles)
	}
	want := []review.NotShown{{Path: "deploy/db.sops.yaml", Reason: "it is encrypted"}}
	if !slices.Equal(found.NotShown, want) {
		t.Errorf("not shown = %+v, want %+v", found.NotShown, want)
	}
	for path, shown := range map[string]bool{"deploy/db.sops.yaml": false, "deploy/plain.sops.yaml": true, ".env": true} {
		if slices.ContainsFunc(found.Mentions, func(mention review.Mention) bool { return mention.Path == path }) != shown {
			t.Errorf("%s: shown = %t", path, !shown)
		}
	}
}

func TestAnOldPinInAnEncryptedFileIsFound(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"deploy/db.sops.yaml": "image: acme/operator:1.2.4\npassword: ENC[AES256_GCM,data:x]\nother: ghcr.io/acme/operator:1.2.4"})})
	if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "deploy/db.sops.yaml:3 still has the old version") {
		t.Errorf("obstacles = %q", found.obstacles)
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
		gitHub, update := operator(&fakeGitHub{archive: archive})
		if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "could not be read") {
			t.Errorf("%s: obstacles = %q", name, found.obstacles)
		}
	}
	for _, step := range []string{"archive", "tree"} {
		gitHub, update := operator(&fakeGitHub{failures: map[string]error{step: github.ErrIncomplete}})
		if found := collect(t, gitHub, update); found.obstacles != "the repository lines: the repository is too large to search" {
			t.Errorf("%s: obstacles = %q", step, found.obstacles)
		}
	}
}

func TestAFailureIsTriedAgainLater(t *testing.T) {
	t.Parallel()

	down := errors.New("down")
	for _, step := range []string{"compare", "public", "tags", "release", "branch", "tree", "archive"} {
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

func TestOldDigestsAreFoundAnywhere(t *testing.T) {
	t.Parallel()

	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"lock.txt": "x\nsha256:aaaa"})})
	update.OldDigest, update.NewDigest = "sha256:aaaa", "sha256:bbbb"
	found := collect(t, gitHub, update)
	if last := found.decision.Reasons[len(found.decision.Reasons)-1]; last.Code != policy.PinLeftBehind || found.obstacles != "lock.txt:2 still has the old version of ghcr.io/acme/operator" {
		t.Errorf("reason = %+v, obstacles %q", last, found.obstacles)
	}
	gitHub, update = operator(&fakeGitHub{archive: pack(t, map[string]string{"lock.txt": "x\nsha256:aaaa"})})
	update.OldDigest, update.NewDigest = "sha256:aaaa", "sha256:aaaa"
	if found := collect(t, gitHub, update); found.obstacles != "" {
		t.Errorf("obstacles = %q for a digest that did not change", found.obstacles)
	}
	gitHub = &fakeGitHub{archive: pack(t, map[string]string{"go.sum": "example.com/web v1.0.0 h1:aaaa"})}
	module := facts.Update{Datasource: facts.Go, Package: "example.com/web", OldVersion: "v1.0.0", NewVersion: "v1.1.0", OldDigest: "h1:aaaa", NewDigest: "h1:bbbb"}
	if found := collect(t, gitHub, module); strings.Contains(found.obstacles, "still has the old version") {
		t.Errorf("obstacles = %q for an old hash in go.sum", found.obstacles)
	}
}

func TestOldPinsAreFoundInEveryFormThatUpdatesAreReadFrom(t *testing.T) {
	t.Parallel()

	before, after := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for name, values := range map[string]string{
		"digest in the tag":            "repository: ghcr.io/acme/operator\ntag: 1.2.4@sha256:" + after,
		"registry on its own":          "registry: ghcr.io\nrepository: acme/operator\ntag: 1.2.4@sha256:" + after,
		"name":                         "name: ghcr.io/acme/operator\ntag: 1.2.4",
		"repository and name":          "repository: ghcr.io/acme\nname: operator\ntag: 1.2.4",
		"registry and whole image":     "registry: ghcr.io\nimage: acme/operator:1.2.4",
		"registry with a slash":        "registry: ghcr.io/\nrepository: acme/operator\ntag: 1.2.4",
		"alias":                        "v: &v 1.2.4\na: {repository: ghcr.io/acme/operator, tag: *v}",
		"kustomize":                    "newName: ghcr.io/acme/operator\nnewTag: 1.2.4@sha256:" + after,
		"one of two readings":          "registry: other.example\nrepository: ghcr.io/acme/operator\ntag: 1.2.4",
		"digest without its algorithm": "repository: ghcr.io/acme/operator\ntag: 1.2.5\ndigest: " + before,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"old.yaml": values})})
			update.OldDigest, update.NewDigest = "sha256:"+before, "sha256:"+after
			if found := collect(t, gitHub, update); !strings.HasPrefix(found.obstacles, "old.yaml:") {
				t.Errorf("obstacles = %q", found.obstacles)
			}
		})
	}
}

func TestAnOldDigestWithoutItsAlgorithmIsFoundInFilesThatCannotBeShown(t *testing.T) {
	t.Parallel()

	before := strings.Repeat("a", 64)
	gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{"db.sops.yaml": "x: " + before + "\ny: ENC[AES256_GCM,data:x]"})})
	update.OldDigest, update.NewDigest = "sha256:"+before, "sha256:"+strings.Repeat("b", 64)
	if found := collect(t, gitHub, update); !strings.Contains(found.obstacles, "db.sops.yaml:1 still has the old version") {
		t.Errorf("obstacles = %q", found.obstacles)
	}
}

func TestAnOldDigestWrittenWithAnEscapeIsFound(t *testing.T) {
	t.Parallel()

	before, after := strings.Repeat("a", 64), strings.Repeat("b", 64)
	escaped, continued := `\x61`+before[1:], before[:32]+"\\\n  "+before[32:]
	const (
		nested  = "a: &a {repository: ghcr.io/acme/operator}\nb: &b {<<: *a, x: 1}\n"
		unlined = "old.yaml still has the old version of ghcr.io/acme/operator"
	)
	for name, test := range map[string]struct{ path, text, want string }{
		"key of its own":      {"old.yaml", "repository: ghcr.io/acme/operator\ndigest: \"sha256:" + escaped + `"`, unlined},
		"in nested merges":    {"old.yaml", nested + `prior: {<<: *b, digest: "sha256:` + escaped + `"}`, unlined},
		"image in one piece":  {"old.yaml", `image: "ghcr.io/acme/operator@sha256:` + escaped + `"`, unlined},
		"line continuation":   {"old.yaml", "digest: \"sha256:" + continued + `"`, unlined},
		"also without escape": {"old.yaml", "a: " + before + "\nb: \"" + escaped + `"`, "old.yaml:1 still has the old version of ghcr.io/acme/operator"},
		"the new digest":      {"old.yaml", `digest: "sha256:\x62` + after[1:] + `"`, ""},
		"not YAML":            {"old.txt", `digest: "sha256:` + escaped + `"`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, update := operator(&fakeGitHub{archive: pack(t, map[string]string{test.path: test.text})})
			update.OldDigest, update.NewDigest = "sha256:"+before, "sha256:"+after
			if found := collect(t, gitHub, update); found.obstacles != test.want {
				t.Errorf("obstacles = %q, want %q", found.obstacles, test.want)
			}
		})
	}
}

func TestMixedUpdatesAreStillAskedAbout(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": "five", "acme/api@v3.1.0": "api"}}
	found := collect(t, gitHub, image("quay.io/acme/web", "1.2.4", "1.2.5"), image("ghcr.io/acme/api", "3.1.0", "3.1.0"))
	if found.obstacles != "" || len(found.Findings) != 2 || answered(found.Material, review.Migrations) || found.Findings[0].Detail != "ghcr.io/acme/api 3.1.0" {
		t.Errorf("findings = %+v, obstacles %q", found.Findings, found.obstacles)
	}
}

func TestTheRepositoryIsSearchedAgainWhenTheBaseMoves(t *testing.T) {
	t.Parallel()

	approved := policy.Decision{Outcome: policy.Merge}
	const before, pin = "image: ghcr.io/acme/operator:1.2.4", "image: ghcr.io/acme/operator:1.2.5"
	for name, test := range map[string]struct {
		decision policy.Decision
		change   func(*fakeGitHub, *fakeStore)
		outcome  policy.Outcome
		voided   int
		blobs    int
		failed   bool
	}{
		"base did not move":    {approved, func(*fakeGitHub, *fakeStore) {}, policy.Merge, 0, 0, false},
		"base moved elsewhere": {approved, func(g *fakeGitHub, _ *fakeStore) { g.base = "b2" }, policy.Merge, 0, 0, false},
		"an unrelated file": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.commits["b2"] = "b2", map[string]string{"a.yaml": before, "readme": "hello"}
		}, policy.Merge, 0, 1, false},
		"old pin arrived": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.commits["b2"] = "b2", map[string]string{"a.yaml": before, "b.yaml": "image: ghcr.io/acme/operator:1.2.4"}
		}, policy.Hold, 1, 0, false},
		"comment arrived": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.commits["b2"] = "b2", map[string]string{"a.yaml": before, "b.yaml": "# hold operator back"}
		}, policy.Hold, 1, 1, false},
		"still waiting, changed": {waiting, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.commits["b2"] = "b2", map[string]string{"a.yaml": before, "b.yaml": "# hold operator back"}
		}, "", 1, 1, false},
		"the same file changed": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.commits["b2"] = "b2", map[string]string{"a.yaml": before + "\n# note"}
		}, policy.Hold, 1, 0, false},
		"branch unknown": {approved, func(g *fakeGitHub, _ *fakeStore) { g.failures = map[string]error{"branch": errors.New("down")} }, policy.Hold, 0, 0, true},
		"trees unknown": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.failures = "b2", map[string]error{"tree": errors.New("down")}
		}, policy.Hold, 0, 0, true},
		"files unreadable": {approved, func(g *fakeGitHub, _ *fakeStore) {
			g.base, g.commits["b2"], g.failures = "b2", map[string]string{"a.yaml": before, "readme": "hello"}, map[string]error{"blob": errors.New("down")}
		}, policy.Hold, 0, 1, true},
		"not confirmed":  {approved, func(g *fakeGitHub, s *fakeStore) { g.base, s.confirmErr = "b2", errors.New("down") }, policy.Hold, 0, 0, true},
		"review unknown": {approved, func(_ *fakeGitHub, s *fakeStore) { s.state = store.ReviewState{} }, policy.Hold, 0, 0, false},
		"store down":     {approved, func(_ *fakeGitHub, s *fakeStore) { s.err = errors.New("down") }, policy.Hold, 0, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub, update := operator(&fakeGitHub{base: "b1", start: "b1", archive: pack(t, map[string]string{"a.yaml": before}), commits: map[string]map[string]string{"head": {"a.yaml": pin}}})
			reviews := &fakeStore{state: missing}
			desk := newDesk(t, gitHub, reviews)
			snapshot := facts.Snapshot{Subject: facts.Subject{HeadSHA: "head"}, BaseSHA: "b1", Updates: []facts.Update{update}}
			if _, err := desk.Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
				t.Fatalf("%d reviews, %v", len(reviews.added), err)
			}
			first := gitHub.blobs
			test.change(gitHub, reviews)
			decision, err := desk.Offer(t.Context(), store.Lease{}, test.decision, snapshot)
			if decision.Outcome != test.outcome || (err != nil) != test.failed || reviews.voided != test.voided || gitHub.blobs-first != test.blobs || gitHub.archives != 1 {
				t.Errorf("outcome %q, error %v, %d voided, %d files and %d archives read", decision.Outcome, err, reviews.voided, gitHub.blobs-first, gitHub.archives)
			}
			if last := decision.Reasons; name == "the same file changed" && last[len(last)-1].Code != policy.BaseChanged {
				t.Errorf("reasons = %+v", last)
			}
			if test.failed || test.voided > 0 {
				return
			}
			if _, err := desk.Offer(t.Context(), store.Lease{}, test.decision, snapshot); err != nil || gitHub.blobs-first != test.blobs {
				t.Errorf("searched again without a reason: %d, %v", gitHub.blobs, err)
			}
		})
	}
}

func TestTheSourceOfAnUpdateIsNamedByThePolicyOrItsRegistry(t *testing.T) {
	t.Parallel()

	desk := newDesk(t, &fakeGitHub{}, &fakeStore{})
	for name, test := range map[string]struct {
		update facts.Update
		want   string
	}{
		"named in the policy":                    {facts.Update{Datasource: facts.Container, Package: "quay.io/acme/web"}, "acme/web"},
		"on the registry of a GitHub repository": {facts.Update{Datasource: facts.Container, Package: "ghcr.io/acme/tool/agent"}, "acme/tool"},
		"an action":                              {facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools/setup"}, "acme/tools"},
		"a tool that the policy names":           {facts.Update{Datasource: facts.GitHubReleases, Package: "Acme/Tool"}, "acme/tool"},
		"a tool that the policy does not name":   {facts.Update{Datasource: facts.GitHubReleases, Package: "acme/tools"}, ""},
		"a module that the policy names":         {facts.Update{Datasource: facts.Go, Package: "go.acme.example/lib/v2"}, "acme/lib"},
		"a module that the policy does not name": {facts.Update{Datasource: facts.Go, Package: "go.acme.example/library"}, ""},
		"on another registry":                    {facts.Update{Datasource: facts.Container, Package: "quay.io/acme/other"}, ""},
		"a chart":                                {facts.Update{Datasource: facts.Helm, Package: "web"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if source, known := desk.SourceOf(test.update); source.Repository != test.want || known != (test.want != "") {
				t.Errorf("source = %+v, known %t, want %q", source, known, test.want)
			}
		})
	}
}

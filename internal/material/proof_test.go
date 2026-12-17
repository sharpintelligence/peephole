package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

func TestADigestIsTheSameVersionOnlyWhenProven(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		update   facts.Update
		upstream []string
		obstacle string
		asked    bool
		notes    int
	}{
		"full release":               {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"v1.2.3", "v1.2.4"}, "", false, 0},
		"longer versions exist":      {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"1.2.3", "1.2.3.10", "1.2.3.11"}, "", true, 3},
		"moving tag, no release":     {image("quay.io/acme/web", "1.2", "1.2"), []string{"v1.2.0", "v1.2.1", "v1.3.0"}, "", true, 2},
		"security rebuild exists":    {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"v1.2.3", "v1.2.3-hotfix1"}, "", true, 2},
		"release candidate":          {image("quay.io/acme/web", "1.2.3-rc.1", "1.2.3-rc.1"), []string{"v1.2.3-rc.1"}, "", true, 1},
		"nightly":                    {image("quay.io/acme/web", "1.2.3-nightly", "1.2.3-nightly"), []string{"v1.2.3"}, "names no full version", false, 0},
		"development":                {image("quay.io/acme/web", "0.0.0-dev", "0.0.0-dev"), nil, "names no full version", false, 0},
		"latest":                     {image("quay.io/acme/web", "latest", "latest"), []string{"v1.2.3"}, "names no full version", false, 0},
		"no such tag":                {image("quay.io/acme/web", "1.2.3", "1.2.3"), nil, "names no full version", false, 0},
		"git tags alone":             {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-v1.2.4"}, "", false, 0},
		"moving, git tags alone":     {image("quay.io/acme/web", "1.2", "1.2"), []string{"-v1.2", "-v1.2.1"}, "names no full version", false, 0},
		"mapped, git tags alone":     {image("golang", "1.26.1-alpine3.22", "1.26.1-alpine3.22"), []string{"-go1.26.1", "-go1.26.10", "-go1.26rc1"}, "", false, 0},
		"underscores":                {image("postgres", "18.1-alpine", "18.1-alpine"), []string{"-REL_18_1", "-REL_18_BETA1", "-REL_18_10"}, "", false, 0},
		"longer, only with a suffix": {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-v1.2.3.10-stable"}, "names no full version", false, 0},
		"longer, build metadata":     {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-v1.2.3.11+build"}, "names no full version", false, 0},
		"longer candidate":           {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-v1.2.3.1-rc1"}, "names no full version", false, 0},
		"numbered builds":            {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-v1.2.3-b11", "-v1.2.3-b12"}, "names no full version", false, 0},
		"longer without a v":         {image("quay.io/acme/open", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-1.2.3.1"}, "names no full version", false, 0},
		"its own candidates":         {image("quay.io/acme/web", "1.2.3", "1.2.3"), []string{"-v1.2.3", "-v1.2.3-rc.1", "-v1.2.3-beta2"}, "", false, 0},
		"open pattern, nightly":      {image("quay.io/acme/open", "1.2.3-nightly", "1.2.3-nightly"), []string{"-v1.2.3"}, "names no full version", false, 0},
		"open pattern, candidate":    {image("quay.io/acme/open", "1.2.3-rc", "1.2.3-rc"), []string{"-v1.2.3"}, "names no full version", false, 0},
		"nightly in front":           {image("quay.io/acme/nightly", "nightly-1.2.3", "nightly-1.2.3"), []string{"-v1.2.3"}, "names no full version", false, 0},
		"open pattern, flavour":      {image("quay.io/acme/open", "1.2.3-alpine", "1.2.3-alpine"), []string{"-v1.2.3"}, "", false, 0},
		"no source, short":           {image("ubuntu", "24.04", "24.04"), nil, "names no full version", false, 0},
		"no source, a name":          {image("docker.io/library/debian", "trixie-slim", "trixie-slim"), nil, "names no full version", false, 0},
		"new version, git tags":      {image("golang", "1.26.1-alpine", "1.26.2-alpine"), []string{"-go1.26.1", "-go1.26.2"}, "no release for the new version", false, 0},
		"no source":                  {image("docker.io/acme/web", "1.2.3", "1.2.3"), nil, "no repository is known", false, 0},
		"version changes to a short": {image("quay.io/acme/web", "1.2", "1.3"), []string{"v1.2.9", "v1.3.0", "v1.3.1"}, "", true, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := &fakeGitHub{releases: map[string]string{}}
			repository := map[string]string{"golang": "golang/go", "postgres": "postgres/postgres"}[test.update.Package]
			if repository == "" {
				repository = "acme/web"
			}
			for _, tag := range test.upstream {
				if tag, found := strings.CutPrefix(tag, "-"); found {
					gitHub.extra = append(gitHub.extra, repository+"@"+tag)
					continue
				}
				gitHub.releases[repository+"@"+tag] = "notes of " + tag
			}
			found := collect(t, gitHub, test.update)
			if !strings.Contains(found.obstacles, test.obstacle) || (test.obstacle == "") != (found.obstacles == "") {
				t.Fatalf("obstacles = %q, want %q", found.obstacles, test.obstacle)
			}
			if test.obstacle != "" {
				return
			}
			if asked := !answered(found.Material, review.Migrations); asked != test.asked || len(found.ReleaseNotes) != test.notes {
				t.Errorf("asked = %t with %d notes, want %t with %d", asked, len(found.ReleaseNotes), test.asked, test.notes)
			}
		})
	}
}

func TestVersionsThatExistOnlyWithASuffixAreAGap(t *testing.T) {
	t.Parallel()

	for tag, gap := range map[string]bool{"v1.2.4-hotfix1": true, "v1.2.4+build7": true, "v1.2.4-rc.1": false, "v1.2.5-hotfix1": false, "v1.2.3-hotfix1": false, "v1.2.6-hotfix1": false, "nightly": false} {
		gitHub := &fakeGitHub{releases: map[string]string{"acme/web@v1.2.5": "five"}, extra: []string{"acme/web@v1.2.3", "acme/web@" + tag}}
		found := collect(t, gitHub, image("quay.io/acme/web", "1.2.3", "1.2.5"))
		if got := strings.Contains(found.obstacles, "only with a suffix"); got != gap || !gap && found.obstacles != "" {
			t.Errorf("%s: obstacles = %q", tag, found.obstacles)
		}
	}
}

func TestLeftoversAreFoundInEverySpelling(t *testing.T) {
	t.Parallel()

	update := image("docker.io/library/nginx", "1.29.1-alpine", "1.29.2-alpine")
	for name, test := range map[string]struct {
		path, text string
		left       bool
	}{
		"short name":         {"a/pod.txt", "run nginx:1.29.1-alpine now", true},
		"alias":              {"a/x.yaml", "image: index.docker.io/library/nginx:1.29.1-alpine", true},
		"split":              {"a/values.yaml", "web:\n  image:\n    repository: nginx\n    tag: 1.29.1-alpine", true},
		"split, registry":    {"a/values.yaml", "image: {registry: docker.io, repository: library/nginx, tag: 1.29.1-alpine}", true},
		"kustomize":          {"a/kustomization.yaml", "images:\n  - name: web\n    newName: nginx\n    newTag: 1.29.1-alpine", true},
		"behind a scheme":    {"a/x.txt", "docker://nginx:1.29.1-alpine", true},
		"quoted":             {"a/x.json", `{"image": "nginx:1.29.1-alpine"}`, true},
		"new tag":            {"a/x.yaml", "image: nginx:1.29.2-alpine", false},
		"other flavour":      {"a/x.yaml", "image: nginx:1.29.1", false},
		"another image":      {"a/x.yaml", "image: acme/nginx:1.29.1-alpine", false},
		"part of a name":     {"a/x.yaml", "image: my-nginx:1.29.1-alpine", false},
		"split, other image": {"a/values.yaml", "image: {repository: acme/nginx, tag: 1.29.1-alpine}", false},
	} {
		gitHub := &fakeGitHub{archive: pack(t, map[string]string{test.path: test.text}), releases: map[string]string{"nginx/nginx@release-1.29.2": "two"}}
		found := collect(t, gitHub, update)
		if left := strings.Contains(found.obstacles, "still"); left != test.left || !left && found.obstacles != "" {
			t.Errorf("%s: obstacles = %q", name, found.obstacles)
		}
	}
}

func TestTheReviewerSeesWhatMayBelongTogether(t *testing.T) {
	t.Parallel()

	const pin = "image: ghcr.io/acme/controller:1.2.4@sha256:bbbb"
	for name, test := range map[string]struct{ text, want string }{
		"sibling image":      {"a: {" + pin + "}\n\n\n\n\n\nwebhook: ghcr.io/acme/webhook:0.9.0", "ghcr.io/acme/webhook:0.9.0"},
		"chart":              {pin + "\n\n\n\n\n\nchart: acme-stack\nchartVersion: 0.22.1", "chartVersion: 0.22.1"},
		"rest of the line":   {`- {version: 1.2.3, ` + pin + `}`, "version: 1.2.3"},
		"comment far away":   {pin + strings.Repeat("\n", 60) + "# keep in step with the chart", "keep in step"},
		"comment at the end": {pin + "\nargs: " + strings.Repeat("x", 600) + " # keep in step", "keep in step"},
	} {
		gitHub := &fakeGitHub{
			archive: pack(t, map[string]string{"deploy.yaml": test.text}), files: []change.File{{Path: "deploy.yaml", Patch: "@@ -1 +1 @@\n-x\n+y"}},
			releases: map[string]string{"acme/controller@v1.2.4": "four"},
		}
		found := collect(t, gitHub, image("ghcr.io/acme/controller", "1.2.3", "1.2.4"))
		var shown strings.Builder
		for _, mention := range found.Mentions {
			shown.WriteString(mention.Text + "\n")
		}
		if found.obstacles != "" || answered(found.Material, review.CompanionPins) || !strings.Contains(shown.String(), test.want) {
			t.Errorf("%s: answered by code %t, obstacles %q, shown\n%s", name, answered(found.Material, review.CompanionPins), found.obstacles, shown.String())
		}
	}
}

func TestOtherImagesOfThePublisherAreShownNearby(t *testing.T) {
	t.Parallel()

	gitHub := &fakeGitHub{
		archive: pack(t, map[string]string{
			"stack/controller.yaml": "image: ghcr.io/acme/controller:1.2.4", "stack/webhook.yaml": "image: ghcr.io/acme/webhook:0.9.0", "other/app.yaml": "image: ghcr.io/acme/app:3.0.0",
		}),
		files: []change.File{{Path: "stack/controller.yaml", Patch: "+x"}}, releases: map[string]string{"acme/controller@v1.2.4": "four"},
	}
	found := collect(t, gitHub, image("ghcr.io/acme/controller", "1.2.3", "1.2.4"))
	var shown []string
	for _, mention := range found.Mentions {
		shown = append(shown, mention.Path)
	}
	if want := []string{"stack/controller.yaml", "stack/webhook.yaml"}; !slices.Equal(shown, want) {
		t.Errorf("shown = %v, want %v", shown, want)
	}
}

func TestOnlyAPlainRebuildIsAnsweredByCode(t *testing.T) {
	t.Parallel()

	update := image("golang", "1.26.1-alpine", "1.26.1-alpine")
	for kind, asked := range map[facts.ImageChangeKind]bool{
		"": false, facts.PackagesAdded: false, facts.PackagesUpdated: false,
		facts.PackagesJumped: true, facts.PackagesRemoved: true, facts.ProgramsGone: true, facts.SystemChanged: true, facts.SystemUnknown: true,
	} {
		snapshot := facts.Snapshot{Updates: []facts.Update{update}, Advisories: plainScan([]facts.Update{update})}
		if kind != "" {
			snapshot.Advisories.Updates[0].Changes = []facts.ImageChange{{Kind: kind, Platforms: []string{"linux/amd64"}, Names: []string{"deb:libc6@2.36..2.41"}, Total: 1}}
		}
		gitHub, reviews := &fakeGitHub{extra: []string{"golang/go@go1.26.1"}}, &fakeStore{state: missing}
		if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
			t.Fatalf("%s: %d reviews, %v, %v", kind, len(reviews.added), reviews.obstacles, err)
		}
		if got := !answered(reviews.added[0], review.BreakingChanges); got != asked || !answered(reviews.added[0], review.Migrations) {
			t.Errorf("%s: breaking changes asked = %t, want %t", kind, got, asked)
		}
	}
	unscanned := facts.Snapshot{Updates: []facts.Update{update}}
	reviews := &fakeStore{state: missing}
	if _, err := newDesk(t, &fakeGitHub{extra: []string{"golang/go@go1.26.1"}}, reviews).Offer(t.Context(), store.Lease{}, waiting, unscanned); err != nil || answered(reviews.added[0], review.BreakingChanges) {
		t.Errorf("answered without a scan, %v", err)
	}
}

func TestTheScannersFindingsReplaceReleaseNotes(t *testing.T) {
	t.Parallel()

	rebuilt, same := image("golang", "1.26.1-alpine", "1.26.1-alpine"), image("ghcr.io/acme/web", "1.2.3", "1.2.3")
	snapshot := facts.Snapshot{Updates: []facts.Update{rebuilt, same}, Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{
		{
			Update: rebuilt.Key(), NotJudged: []string{"which programs are gone"}, Balances: []facts.Balance{{Platform: "linux/amd64"}},
			Changes: []facts.ImageChange{{Kind: facts.PackagesRemoved, Platforms: []string{"linux/amd64", "linux/arm64"}, Names: []string{"apk:openssl@3.0.1"}, Total: 140}},
		},
		{Update: same.Key()},
	}}}
	gitHub, reviews := &fakeGitHub{extra: []string{"golang/go@go1.26.1", "acme/web@v1.2.3"}}, &fakeStore{state: missing}
	if _, err := newDesk(t, gitHub, reviews).Offer(t.Context(), store.Lease{}, waiting, snapshot); err != nil || len(reviews.added) != 1 {
		t.Fatalf("%d reviews, obstacles %v, %v", len(reviews.added), reviews.obstacles, err)
	}
	bundles, err := review.NewBundles(snapshot, reviews.added[0])
	if err != nil || !slices.Equal(bundles[0].Asked(), []review.Question{review.ShouldExist, review.BreakingChanges, review.CompanionPins}) {
		t.Fatalf("asked %v, %v", bundles[0].Asked(), err)
	}
	for _, want := range []string{
		"- image 1: 140 packages are gone (name@version)\n", "- image 1: vulnerabilities: 0 critical and high before, 0 after; 0 new\n", "- image 1: the scanner could not judge 1 things\n",
		"- image 2: the scanner found no difference in packages or programs\n",
		"are gone (name@version): apk:openssl@3.0.1 on linux/amd64 and linux/arm64, and 139 more\n", "could not judge 1 things: which programs are gone\n", "image 1: docker golang:",
	} {
		if !strings.Contains(bundles[0].Questions[1].Text, want) {
			t.Errorf("%q is missing in\n%s", want, bundles[0].Questions[1].Text)
		}
	}
}

package review_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

// usualQuestions are asked about a change that code could judge.
func usualQuestions() []review.Question {
	return []review.Question{review.ShouldExist, review.Migrations, review.BreakingChanges, review.CompanionPins}
}

func unreadMaterial() review.Material {
	return review.Material{
		Unread:       []string{"uv.lock: no check covers this change yet"},
		Diff:         []review.FileDiff{{Path: "uv.lock", Patch: "@@ -10,3 +10,3 @@ [[package]]\n name = \"httpx\"\n-version = \"0.28.1\"\n+version = \"0.29.0\"\n source = { registry = \"https://pypi.org/simple\" }\n\\ No newline at end of file"}},
		ReleaseNotes: []review.ReleaseNote{{Package: "what the bot wrote", URL: "https://github.com/acme/shop/pull/7", Text: "httpx 0.29.0 drops Python 3.8. See [the notes](https://example.com/httpx/releases)."}},
	}
}

func TestAChangeThatCodeCannotReadIsAskedAboutAsAWhole(t *testing.T) {
	t.Parallel()

	bundles, err := review.NewBundles(facts.Snapshot{Title: "Bump httpx"}, unreadMaterial())
	if err != nil || len(bundles) != 1 || !slices.Equal(bundles[0].Asked(), []review.Question{review.UnreadChanges}) || len(bundles[0].Obstacles()) != 0 {
		t.Fatalf("%+v, %v", bundles, err)
	}
	text := bundles[0].Questions[0].Text
	for _, want := range []string{"uv.lock: no check covers this change yet", "uv.lock:11: -version = \"0.28.1\"", "uv.lock:11: +version = \"0.29.0\"", "uv.lock:12:  source", "source: https://github.com/acme/shop/pull/7"} {
		if !strings.Contains(text, want) {
			t.Errorf("the prompt lacks %q", want)
		}
	}
	if strings.Contains(text, "Code has already checked") || strings.Contains(text, "No newline") {
		t.Errorf("the prompt says too much:\n%s", text)
	}
	if answer, refused := bundles[0].Briefs()[0].Read(reply("no", "Only httpx moved to 0.29.0.", "uv.lock:11")); refused != nil || answer.Reply != review.No {
		t.Errorf("%+v, %v", answer, refused)
	}
	if _, refused := bundles[0].Briefs()[0].Read(reply("no", "Only httpx moved to 0.29.0.", "uv.lock:40")); refused == nil {
		t.Error("a line that is not shown counts as a source")
	}
	if answer, refused := bundles[0].Briefs()[0].Read(reply("no", "Only httpx moved to 0.29.0.", "https://example.com/httpx/releases")); refused != nil || !slices.Equal(answer.Claims[0].Sources, []string{"https://github.com/acme/shop/pull/7"}) {
		t.Errorf("a link in a note: %+v, %v", answer, refused)
	}
	for _, address := range []string{"https://example.com/httpx", "https://example.com/httpx/releases/2", "https://example.com"} {
		if _, refused := bundles[0].Briefs()[0].Read(reply("no", "Only httpx moved to 0.29.0.", address)); refused == nil {
			t.Errorf("%s counts as a source", address)
		}
	}
}

func TestAnUnreadPartIsAskedAboutBesideTheUpdates(t *testing.T) {
	t.Parallel()

	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.PyPI, Package: "httpx"}}}
	bundles, err := review.NewBundles(snapshot, unreadMaterial())
	if err != nil || len(bundles) != 1 || !slices.Equal(bundles[0].Asked(), review.Questions()) {
		t.Fatalf("%+v, %v", bundles, err)
	}
	for _, prompt := range bundles[0].Questions {
		if strings.Contains(prompt.Text, "Code has already checked") {
			t.Errorf("%s says that code checked the change", prompt.Question)
		}
		if strings.Count(prompt.Text, "uv.lock: no check covers this change yet") != 1 {
			t.Errorf("%s does not say once what code could not judge", prompt.Question)
		}
	}
}

func TestALongUnreadChangeCannotBeApproved(t *testing.T) {
	t.Parallel()

	material := unreadMaterial()
	material.Diff[0].Patch = "@@ -1,1 +1,20000 @@\n" + strings.Repeat("+another line\n", 20000)
	bundles, err := review.NewBundles(facts.Snapshot{}, material)
	if err != nil || len(bundles[0].Obstacles()) == 0 {
		t.Fatalf("%+v, %v", bundles, err)
	}
}

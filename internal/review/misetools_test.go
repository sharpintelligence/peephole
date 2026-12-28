package review_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	miseIsExplained = "an update that is listed as a tool in mise.toml is the version of a program that this repository installs with mise, a manager of tools."
	miseIsChecked   = "every address in mise.lock is that of a file of this release with the same name as before apart from the version, every checksum is the one that github states for that file, and the commit of that tag and the name, size and checksum of every file of the release are what peephole saw when it first looked at the release"
	miseIsNotRead   = "code has read none of the files. it has not checked whether this repository installs its tools with mise.lock, or what other configuration of mise applies."
	miseLinesRefuse = "no line of mise.lock is enough, and neither is a line of mise.toml that is only a header in brackets or only gives one key a version or a number in quotes, whatever the key: code refuses them."
)

func miseTool() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/quill", OldVersion: "1.2.3", NewVersion: "1.2.4", Files: []string{"mise.toml", "mise.lock"},
		Tool: &facts.ToolInput{Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag},
	}
}

func TestPromptsAboutAToolOfMise(t *testing.T) {
	t.Parallel()

	for question, own := range written(t, review.Material{}, miseTool()) {
		for _, text := range []string{
			miseIsExplained, "code has already checked the following about this update", miseIsChecked + ", and the required checks of this commit passed.", miseIsNotRead, toolAdvisories,
		} {
			if !strings.Contains(own, text) {
				t.Errorf("%s does not say %q:\n%s", question, text, own)
			}
		}
		for _, word := range []string{"an input of", "to an action", "of a workflow with", "image", "module", "go.sum"} {
			if strings.Contains(own, word) {
				t.Errorf("%s speaks of %q:\n%s", question, word, own)
			}
		}
		if strings.Contains(own, miseLinesRefuse) != (question == review.Migrations) {
			t.Errorf("%s: the lines that code refuses:\n%s", question, own)
		}
	}
	bundle, err := newBundle(facts.Snapshot{Updates: []facts.Update{miseTool()}}, review.Material{})
	if err != nil {
		t.Fatal(err)
	}
	const listed = "tool 1: github-releases acme/quill: 1.2.3  -> 1.2.4  in mise.toml, mise.lock, as the tool quill in mise.toml; its release has the tag v1.2.4\n"
	if text := bundle.Questions[0].Text; !strings.Contains(text, listed) {
		t.Errorf("the tool is not listed:\n%s", text)
	}
}

func TestPromptsAboutAToolOfMiseBesideOtherUpdates(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		other facts.Update
		says  []string
	}{
		"an image": {facts.Update{Datasource: facts.Container, Package: "web"}, []string{
			"the diff changes nothing but image tags and digests and the versions of tools in mise.toml with what mise.lock says about them, and the required checks of this commit passed.",
		}},
		"a tool that an action installs": {toolVersion(), []string{
			"an update that is listed as a tool and as an input of an action is the version of a program that a workflow of this repository passes to an action as an input.",
			"code has already checked the following about the tools that actions install, so do not judge it", toolIsNotRead,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for question, own := range written(t, review.Material{}, test.other, miseTool()) {
				for _, text := range append(test.says, miseIsExplained, "code has already checked the following about the tools in mise.toml, so do not judge it", miseIsChecked+".", miseIsNotRead) {
					if !strings.Contains(own, text) {
						t.Errorf("%s does not say %q:\n%s", question, text, own)
					}
				}
				if strings.Count(own, "the required checks of this commit passed") != 1 || strings.Contains(own, "about this update") {
					t.Errorf("%s says how often that the checks passed, or speaks of one update:\n%s", question, own)
				}
			}
		})
	}
}

const (
	inBothIsExplained = "an update that is listed both as a tool in mise.toml and as an input of an action is one tool that goes to one version in both places"
	inBothIsChecked   = inBothIsExplained + ", and both lists of checks apply to it: the first to the workflow, the second to mise.toml and mise.lock."
)

func toolInBoth() facts.Update {
	update, input := miseTool(), toolVersion()
	update.Files, update.Uses = append(input.Files, update.Files...), input.Uses
	update.Tool.Action, update.Tool.Input = input.Tool.Action, input.Tool.Input
	return update
}

func TestPromptsAboutAToolInAnInputAndInMise(t *testing.T) {
	t.Parallel()

	for name, updates := range map[string][]facts.Update{"alone": {toolInBoth()}, "beside others": {toolInBoth(), toolVersion(), miseTool()}} {
		for question, own := range written(t, review.Material{}, updates...) {
			for _, text := range []string{
				"an update that is listed as a tool and as an input of an action is the version of a program that a workflow of this repository passes to an action as an input.",
				"code has already checked the following about the tools that actions install, so do not judge it", toolIsChecked, toolIsNotRead,
				miseIsExplained, "code has already checked the following about the tools in mise.toml, so do not judge it", miseIsChecked + ".", miseIsNotRead, inBothIsChecked,
			} {
				if !strings.Contains(own, text) {
					t.Errorf("%s: %s does not say %q:\n%s", name, question, text, own)
				}
			}
			if strings.Count(own, "the required checks of this commit passed") != 1 {
				t.Errorf("%s: %s does not say once that the checks passed:\n%s", name, question, own)
			}
		}
	}
	for question, own := range written(t, review.Material{}, toolVersion(), miseTool()) {
		if strings.Contains(own, inBothIsExplained) {
			t.Errorf("%s takes two tools for one:\n%s", question, own)
		}
	}
	snapshot := facts.Snapshot{Updates: []facts.Update{toolInBoth()}}
	bundle, err := newBundle(snapshot, review.Material{})
	if err != nil {
		t.Fatal(err)
	}
	const listed = "tool 1: github-releases acme/quill: 1.2.3  -> 1.2.4  in .github/workflows/release.yml, mise.toml, mise.lock, as the tool quill in mise.toml and as the input tool-version of the action acme/setup-tool at .github/workflows/release.yml:9, .github/workflows/release.yml:20; its release has the tag v1.2.4\n"
	if text := bundle.Questions[0].Text; !strings.Contains(text, listed) {
		t.Errorf("the tool is not listed:\n%s", text)
	}
	alone, err := review.NewBundlesWithoutCode(snapshot, review.Material{})
	if err != nil {
		t.Fatal(err)
	}
	for _, prompt := range alone[0].Questions {
		if own := strings.ToLower(prompt.Text); !strings.Contains(own, inBothIsExplained+".") || strings.Contains(own, "lists of checks") {
			t.Errorf("a reviewer alone gets for %s:\n%s", prompt.Question, own)
		}
	}
}

func TestAReviewerAloneIsToldWhatAToolOfMiseIs(t *testing.T) {
	t.Parallel()

	bundles, err := review.NewBundlesWithoutCode(facts.Snapshot{Updates: []facts.Update{miseTool()}}, review.Material{})
	if err != nil || len(bundles) != 1 {
		t.Fatalf("%d bundles, %v", len(bundles), err)
	}
	for _, prompt := range bundles[0].Questions {
		own := strings.ToLower(untrustedText.ReplaceAllString(prompt.Text, ""))
		if !strings.Contains(own, miseIsExplained) || strings.Contains(own, "code has already checked") || strings.Contains(own, miseIsNotRead) {
			t.Errorf("%s:\n%s", prompt.Question, own)
		}
	}
}

func TestALineOfMiseIsNoProof(t *testing.T) {
	t.Parallel()

	shown := []review.Mention{
		{Path: "mise.toml", Line: 2, Text: `quill = "1.2.4"`}, {Path: "mise.toml", Line: 9, Text: `run = "quill --offline"`}, {Path: "mise.lock", Line: 7, Text: `backend = "github:acme/quill"`},
	}
	for source, accepted := range map[string]bool{"mise.toml:2": false, "mise.toml:9": true, "mise.lock:7": false} {
		report := review.Report{Recommendation: review.Approve, Answers: map[review.Question]review.Answer{
			review.Migrations: {Reply: review.NotHere, Claims: []review.Claim{{Text: "x", Sources: []string{source}}}},
		}}
		if err := report.CheckPlaces(shown); (err == nil) != accepted {
			t.Errorf("%s: %v", source, err)
		}
	}
}

func TestAReviewerWhoSeesALineOfMiseIsToldThatCodeRefusesIt(t *testing.T) {
	t.Parallel()

	image := facts.Update{Datasource: facts.Container, Package: "acme/web"}
	for shown, told := range map[string]bool{"mise.toml": true, "tools/mise.toml": true, "tools/mise.lock": true, "settings.toml": false} {
		material := review.Material{Mentions: []review.Mention{{Path: shown, Line: 4, Text: `POSTGRES_MAJOR = "16"`}}}
		for question, own := range written(t, material, image) {
			if strings.Contains(own, miseLinesRefuse) != (told && question == review.Migrations) {
				t.Errorf("%s with a line of %s:\n%s", question, shown, own)
			}
		}
	}
}

const (
	builtIsExplained = "an update that is listed as a tool and as an argument in a dockerfile is the version of a program that this repository downloads when it builds an image."
	builtIsChecked   = "every address with the version in it is that of a file of this release, every checksum beside one is the one that github states for that file, and the commit of that tag and the name, size and checksum of every file of the release are what peephole saw when it first looked at the release"
	builtIsNotRead   = "code has read none of the files. it has not checked how the image is built, whether a build gives the argument another value, or what a program does that reads the argument in a step of the build."
	builtAndMore     = "an update that is listed as an argument in a dockerfile and in another place as well is one tool that goes to one version in all of them"
	buildLinesRefuse = "no line of a dockerfile is enough that only declares an argument, gives one a version or a number, or adds one address with a checksum, whatever the argument: code refuses them."
)

func builtTool() facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/quill", OldVersion: "1.2.3", NewVersion: "1.2.4", Files: []string{"web/Dockerfile"},
		Tool:            &facts.ToolInput{Argument: "QUILL_VERSION", ReleaseTag: facts.DefaultToolTag},
		LockedArtifacts: []facts.LockedArtifact{{File: "web/Dockerfile", Line: 7}},
	}
}

func hostedTool() facts.Update {
	update := builtTool()
	update.LockedArtifacts = []facts.LockedArtifact{{File: "web/Dockerfile", Line: 7, URL: "https://get.example.org/quill-1.2.4"}}
	return update
}

func toolOfTwoHosts() facts.Update {
	update := hostedTool()
	update.LockedArtifacts = append(update.LockedArtifacts, builtTool().LockedArtifacts...)
	return update
}

func toolEverywhere() facts.Update {
	update, built := toolInBoth(), builtTool()
	update.Files, update.LockedArtifacts = append(update.Files, built.Files...), built.LockedArtifacts
	update.Tool.Argument = built.Tool.Argument
	return update
}

func TestPromptsAboutAToolOfADockerfile(t *testing.T) {
	t.Parallel()

	for question, own := range written(t, review.Material{}, builtTool()) {
		for _, text := range []string{
			builtIsExplained, "code has already checked the following about this update", builtIsChecked + ", and the required checks of this commit passed.", builtIsNotRead, toolAdvisories,
		} {
			if !strings.Contains(own, text) {
				t.Errorf("%s does not say %q:\n%s", question, text, own)
			}
		}
		for _, word := range []string{"an input of", "to an action", "mise", builtAndMore} {
			if strings.Contains(own, word) {
				t.Errorf("%s speaks of %q:\n%s", question, word, own)
			}
		}
		if strings.Contains(own, buildLinesRefuse) != (question == review.Migrations) {
			t.Errorf("%s: the lines that code refuses:\n%s", question, own)
		}
	}
	for name, updates := range map[string][]facts.Update{"everywhere": {toolEverywhere()}, "beside others": {toolVersion(), miseTool(), builtTool()}} {
		for question, own := range written(t, review.Material{}, updates...) {
			for _, text := range []string{
				toolIsChecked, miseIsChecked + ".", builtIsChecked + ".", builtIsNotRead,
				"about the tools that actions install, so", "about the tools in mise.toml, so", "about the tools in a dockerfile, so",
			} {
				if !strings.Contains(own, text) {
					t.Errorf("%s: %s does not say %q:\n%s", name, question, text, own)
				}
			}
			if strings.Contains(own, builtAndMore+", and the list of checks for each of these places applies to it.") != (name == "everywhere") || strings.Count(own, "the required checks of this commit passed") != 1 {
				t.Errorf("%s: %s:\n%s", name, question, own)
			}
		}
	}
	image := facts.Update{Datasource: facts.Container, Package: "web"}
	for question, own := range written(t, review.Material{}, image, builtTool()) {
		if !strings.Contains(own, "the diff changes nothing but image tags and digests and the versions of tools in arguments of a dockerfile with the checksums of their downloads, and") {
			t.Errorf("%s:\n%s", question, own)
		}
	}
	for shown, told := range map[string]bool{"web/Dockerfile": true, "web/settings.toml": false} {
		for question, own := range written(t, review.Material{Mentions: []review.Mention{{Path: shown, Line: 4, Text: "ARG MAJOR=16"}}}, image) {
			if strings.Contains(own, buildLinesRefuse) != (told && question == review.Migrations) {
				t.Errorf("%s with a line of %s:\n%s", question, shown, own)
			}
		}
	}
}

// TestPromptsAboutADownloadFromAnotherHost says what a checksum was compared
// with, which for such a download is nothing that GitHub states.
func TestPromptsAboutADownloadFromAnotherHost(t *testing.T) {
	t.Parallel()

	const (
		before = "a published release with exactly the tag that the update names, "
		signed = "every checksum of a download from another host is the one in the notes of this release, in the checksum files beside the download, which the release signs with a key that the operator lists for the project, and of the file itself, and the commit of that tag"
		stated = "with the version in it is that of a file of this release, every checksum beside one is the one that github states for that file, "
		read   = "code has downloaded the files from other hosts to compute their checksums and has not looked at what any file does. it has not checked how the image is built"
	)
	for name, test := range map[string]struct {
		updates []facts.Update
		want    string
	}{
		"another host": {[]facts.Update{hostedTool()}, before + signed},
		"both hosts":   {[]facts.Update{toolOfTwoHosts()}, before + "every address on github.com " + stated + signed},
		"two tools":    {[]facts.Update{hostedTool(), builtTool()}, before + "every address on github.com " + stated + signed},
	} {
		for question, own := range written(t, review.Material{}, test.updates...) {
			if !strings.Contains(own, test.want) || !strings.Contains(own, read) || strings.Contains(own, "read none of the files") {
				t.Errorf("%s: %s:\n%s", name, question, own)
			}
		}
	}
}

func TestWhereAToolOfADockerfileIsListed(t *testing.T) {
	t.Parallel()

	for want, update := range map[string]facts.Update{
		"in web/Dockerfile, as the argument QUILL_VERSION in web/Dockerfile; its release has the tag v1.2.4\n":                                                                                                                                                  builtTool(),
		"as the tool quill in mise.toml and as the argument QUILL_VERSION in web/Dockerfile and as the input tool-version of the action acme/setup-tool at .github/workflows/release.yml:9, .github/workflows/release.yml:20; its release has the tag v1.2.4\n": toolEverywhere(),
	} {
		snapshot := facts.Snapshot{Updates: []facts.Update{update}}
		bundle, err := newBundle(snapshot, review.Material{})
		if err != nil {
			t.Fatal(err)
		}
		if text := bundle.Questions[0].Text; !strings.Contains(text, want) {
			t.Errorf("%q is not in\n%s", want, text)
		}
		alone, err := review.NewBundlesWithoutCode(snapshot, review.Material{})
		if err != nil {
			t.Fatal(err)
		}
		for _, prompt := range alone[0].Questions {
			if own := strings.ToLower(prompt.Text); !strings.Contains(own, builtIsExplained) || strings.Contains(own, "code has already checked") || strings.Contains(own, "list of checks") {
				t.Errorf("a reviewer alone gets for %s:\n%s", prompt.Question, own)
			}
		}
	}
}

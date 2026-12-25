package controller_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

// absence is a version that its registry can stop having, and have again.
type absence struct {
	*fixture
	gone, back func()
}

func absentAction(t *testing.T) absence {
	t.Helper()
	f, host := newActionFixture(t)
	ask := func() { f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host) }
	return absence{f, func() { delete(host.tags, "v1.2.4"); ask() }, func() { host.tags["v1.2.4"] = newCommit; ask() }}
}

func absentRelease(f *fixture) absence {
	return awayRelease(f, facts.Release{Availability: facts.Missing}, nil)
}

func awayRelease(f *fixture, away facts.Release, err error) absence {
	there := f.releases.release
	away.CheckedAt = there.CheckedAt
	return absence{f, func() { f.releases.release, f.releases.err = away, err }, func() { f.releases.release, f.releases.err = there, nil }}
}

func absentImage(t *testing.T) absence {
	t.Helper()
	return absentRelease(newFixture(t))
}

func refusedImage(t *testing.T) absence {
	t.Helper()
	return awayRelease(newFixture(t), facts.Release{Availability: facts.Unsupported, Content: facts.ContentUnverified, NotServed: true}, nil)
}

func absentOfficialImage(t *testing.T) absence {
	t.Helper()
	f := newFixture(t)
	f.gitHub.pulls[0].Title = "Update golang to v1.2.4"
	for commit, image := range map[string]string{"fork": webImage("1.2.3", "a"), head: webImage("1.2.4", "b")} {
		f.gitHub.contents[commit+" deploy/values.yaml"] = strings.Replace(image, "registry.example/web", "golang", 1)
	}
	return absentRelease(f)
}

func absentModule(t *testing.T) absence {
	t.Helper()
	f, _ := withModules(t, modulePolicy)
	return absentRelease(f)
}

func absentTool(t *testing.T) absence {
	t.Helper()
	f, host := newToolFixture(t)
	releases := host.releases
	return absence{f, func() { host.releases = nil; f.ask(host) }, func() { host.releases = releases; f.ask(host) }}
}

func hiddenTool(t *testing.T) absence {
	t.Helper()
	f, host := newToolFixture(t)
	return absence{f, func() { host.away = true; f.ask(host) }, func() { host.away = false; f.ask(host) }}
}

func untaggedTool(t *testing.T) absence {
	t.Helper()
	f, host := newToolFixture(t)
	noCommit := fmt.Errorf("read tag: %w: it points to a %q", github.ErrIncomplete, "tree")
	return absence{f, func() { host.noCommit = noCommit; f.ask(host) }, func() { host.noCommit = nil; f.ask(host) }}
}

// TestAVersionThatWasGoneSoaksFromItsReturn sees a version serve the pinned
// content, then not at all for most of a soak, and then again.
func TestAVersionThatWasGoneSoaksFromItsReturn(t *testing.T) {
	t.Parallel()

	const (
		day      = 24 * time.Hour
		returned = "gone and seen again " + time.DateOnly + ", the soak counts from then"
		noted    = "the registry did not have this version for a time after it had served the pinned content; peephole saw it serve that content again at "
	)
	for name, test := range map[string]struct {
		version func(*testing.T) absence
		pinned  time.Duration
		atFirst string
		away    policy.Code
	}{
		"action":                                    {absentAction, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"action that the bot pinned before":         {absentAction, 10 * day, "verdict-missing", policy.ReleaseMissing},
		"action that the bot pinned in between":     {absentAction, 4 * day, "soaking verdict-missing", policy.ReleaseMissing},
		"official image that its registry dates":    {absentOfficialImage, 0, "verdict-missing", policy.ReleaseMissing},
		"official image that the bot pinned before": {absentOfficialImage, 10 * day, "verdict-missing", policy.ReleaseMissing},
		"image of another registry":                 {absentImage, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"image that the bot pinned before":          {absentImage, 10 * day, "verdict-missing", policy.ReleaseMissing},
		"image that its registry refused":           {refusedImage, 0, "soaking verdict-missing", policy.ContentUnverified},
		"refused image that the bot pinned before":  {refusedImage, 10 * day, "verdict-missing", policy.ContentUnverified},
		"module":       {absentModule, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"tool version": {absentTool, 0, "soaking verdict-missing", policy.ReleaseMissing},
		"tool version whose repository was not public": {hiddenTool, 0, "soaking verdict-missing", policy.ContentUnverified},
		"tool version whose tag named no commit":       {untaggedTool, 0, "soaking verdict-missing", policy.RegistryUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			started := time.Now()
			version := test.version(t)
			if test.pinned != 0 {
				version.gitHub.pushes[0].At = started.Add(-test.pinned)
			}
			if got := version.poll(t); got.codes != test.atFirst {
				t.Fatalf("at first: %+v, want %s", got, test.atFirst)
			}
			version.aged(t, day)
			version.gone()
			for range 2 {
				if got := version.poll(t); !strings.Contains(got.codes, string(test.away)) || got.codeOutcome == policy.Merge {
					t.Fatalf("while it is gone: %+v", got)
				}
				version.aged(t, 3*day)
			}
			version.back()
			if got := version.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
				t.Fatalf("when it is back: %+v, want a soak that starts again", got)
			}
			soaking := version.details(t, policy.Soaking)
			if len(soaking) != 1 {
				t.Fatalf("soaking = %q", soaking)
			}
			_, text, _ := strings.Cut(soaking[0], " until ")
			until, err := time.Parse(time.RFC3339, text)
			if from := until.Add(-7 * day); err != nil || from.Before(started.Add(-time.Minute)) || from.After(time.Now().Add(time.Minute)) {
				t.Errorf("soaking = %q, want a soak from the return after %v, %v", soaking, started, err)
			}
			comment := version.gitHub.comments[101]
			if !strings.Contains(comment, time.Now().UTC().Format(returned)) && !strings.Contains(comment, started.UTC().Format(returned)) {
				t.Errorf("the comment does not say when the version was back:\n%s", comment)
			}
			if !strings.Contains(comment, noted) || strings.Contains(comment, "its registry received it") {
				t.Errorf("the comment has no note about the return, or dates the version by its registry:\n%s", comment)
			}
			version.aged(t, 7*day)
			version.back()
			if got := version.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("a soak after it was back: %+v", got)
			}
		})
	}
}

// TestAnImageThatWasOutOfReachKeepsItsSoak sees an image serve the pinned
// content, then for most of a soak only answers that are not recorded as a
// gap, and then the content again.
func TestAnImageThatWasOutOfReachKeepsItsSoak(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour
	for name, test := range map[string]struct {
		away facts.Release
		err  error
		code policy.Code
	}{
		"registry that does not answer": {facts.Release{Availability: facts.Unreachable, Content: facts.ContentUnverified}, errors.New("down"), policy.RegistryUnreachable},
		"tag on other content while the pinned content cannot be pulled": {facts.Release{
			Availability: facts.Available, Content: facts.ContentDiffers, ServedDigest: "sha256:" + strings.Repeat("c", 64), Gone: "the pinned content can no longer be pulled from the registry", TagsListed: true,
		}, nil, policy.ContentGone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			version := awayRelease(newFixture(t), test.away, test.err)
			if got := version.poll(t); got.codes != "soaking verdict-missing" {
				t.Fatalf("at first: %+v", got)
			}
			version.aged(t, day)
			version.gone()
			for range 2 {
				if got := version.poll(t); !strings.Contains(got.codes, string(test.code)) || got.codeOutcome == policy.Merge {
					t.Fatalf("while it is out of reach: %+v", got)
				}
				version.aged(t, 3*day)
			}
			version.back()
			if got := version.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("when it is back: %+v, want the soak from the first sighting", got)
			}
		})
	}
}

// TestAnActionOnAnotherCommitInBetweenNeedsAPerson moves the tag of an action
// that was seen on the pinned commit to another one and back.
func TestAnActionOnAnotherCommitInBetweenNeedsAPerson(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour
	f, host := newActionFixture(t)
	point := func(commit string) {
		host.tags["v1.2.4"] = commit
		f.options.Releases = upstream.New(nil, "", time.Now).WithActions(host)
	}
	f.poll(t)
	f.aged(t, day)
	point(otherCommit)
	if got := f.poll(t); got.codes != "content-mismatch soaking tag-moved verdict-missing" {
		t.Fatalf("on another commit: %+v", got)
	}
	f.aged(t, 6*day)
	point(newCommit)
	for _, later := range []time.Duration{0, 8 * day} {
		f.aged(t, later)
		point(newCommit)
		if got := f.poll(t); got.codeOutcome != policy.NeedsPerson || got.codes != "tag-moved verdict-missing" {
			t.Errorf("back on the pinned commit, %v later: %+v", later, got)
		}
	}
}

package upstream_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const hostedFile = "https://get.example.org/tool-1.2.4.tar.gz"

// fakeJudge answers about downloads from other hosts and keeps what it was asked.
type fakeJudge struct {
	problem string
	err     error
	asked   [][]facts.LockedArtifact
}

func (f *fakeJudge) JudgeDownloads(_ context.Context, _ facts.Update, files []facts.LockedArtifact) (string, error) {
	f.asked = append(f.asked, files)
	return f.problem, f.err
}

func imageUpdate(artifacts ...facts.LockedArtifact) facts.Update {
	update := toolUpdate("1.2.4", facts.DefaultToolTag)
	update.OldVersion, update.Tool, update.LockedArtifacts = "1.2.3", &facts.ToolInput{Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag}, artifacts
	return update
}

func resolverOfTool(judge *fakeJudge) *upstream.Resolver {
	published := now.AddDate(0, 0, -10)
	resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(fakeActions{
		repository: github.Repository{ID: 7, FullName: "acme/tools", Public: true}, tags: map[string]string{"v1.2.4": "commit"},
		releases: []github.Release{{Tag: "v1.2.4", PublishedAt: &published, Assets: []github.Asset{{Name: "a", URL: "https://github.com/acme/tools/a", Digest: "sha256:aa"}}}}, failures: map[string]error{},
	})
	if judge != nil {
		resolver = resolver.WithHostedDownloads(judge)
	}
	return resolver
}

// TestEveryDownloadIsComparedByItsOwnMeans gives the judge of other hosts the
// lines of a Dockerfile that lead there, and nothing else.
func TestEveryDownloadIsComparedByItsOwnMeans(t *testing.T) {
	t.Parallel()

	released := facts.LockedArtifact{File: "Dockerfile", Line: 4, URL: "https://github.com/acme/tools/a", Checksum: "sha256:aa"}
	otherSum := released
	otherSum.Checksum = "sha256:bb"
	hosted := facts.LockedArtifact{File: "Dockerfile", Line: 9, URL: hostedFile, Checksum: "sha256:cc", OldChecksum: "sha256:dd"}
	locked := facts.LockedArtifact{Platform: "linux-x64", URL: hostedFile, Checksum: "sha256:cc"}
	const (
		unlike      = "the checksum for line 4 of Dockerfile is not the one that GitHub states for the file"
		noAddress   = "the address for linux-x64 is not that of one file of the release"
		unconfirmed = "line 9 of Dockerfile: the sources disagree"
	)
	for name, test := range map[string]struct {
		artifacts    []facts.LockedArtifact
		judge        *fakeJudge
		lock         facts.ContentState
		problem      string
		availability facts.Availability
		asked        int
	}{
		"only github.com":                      {[]facts.LockedArtifact{released}, &fakeJudge{problem: "asked in vain"}, facts.ContentMatches, "", facts.Available, 0},
		"another host":                         {[]facts.LockedArtifact{hosted}, &fakeJudge{}, facts.ContentMatches, "", facts.Available, 1},
		"both":                                 {[]facts.LockedArtifact{released, hosted}, &fakeJudge{}, facts.ContentMatches, "", facts.Available, 1},
		"another host that differs":            {[]facts.LockedArtifact{released, hosted}, &fakeJudge{problem: unconfirmed}, facts.ContentDiffers, unconfirmed, facts.Available, 1},
		"another host, and github.com differs": {[]facts.LockedArtifact{otherSum, hosted}, &fakeJudge{}, facts.ContentDiffers, unlike, facts.Available, 0},
		"another host that does not answer":    {[]facts.LockedArtifact{released, hosted}, &fakeJudge{err: errDown}, "", "", facts.Unreachable, 1},
		"an error beside a problem":            {[]facts.LockedArtifact{hosted}, &fakeJudge{problem: unconfirmed, err: errDown}, "", "", facts.Unreachable, 1},
		"nobody to ask about another host":     {[]facts.LockedArtifact{released, hosted}, nil, facts.ContentDiffers, "line 9 of Dockerfile: no configuration says how a download from another host than github.com is compared", facts.Available, 0},
		"another host in a lock file":          {[]facts.LockedArtifact{locked}, &fakeJudge{}, facts.ContentDiffers, noAddress, facts.Available, 0},
		"another host in both files":           {[]facts.LockedArtifact{hosted, locked}, &fakeJudge{}, facts.ContentDiffers, noAddress, facts.Available, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			release, err := resolverOfTool(test.judge).Resolve(t.Context(), imageUpdate(test.artifacts...), upstream.PollAnswerAge)
			if (err != nil) != (test.availability == facts.Unreachable) || release.Availability != test.availability || release.Lock != test.lock || release.LockProblem != test.problem || release.ServedDigest == "" {
				t.Errorf("release = %+v, %v", release, err)
			}
			if test.judge == nil {
				return
			}
			if len(test.judge.asked) != test.asked || test.asked > 0 && !slices.Equal(test.judge.asked[0], []facts.LockedArtifact{hosted}) {
				t.Errorf("asked about %+v", test.judge.asked)
			}
		})
	}
}

// TestAnAnswerAboutOneDownloadIsNoneAboutAnother changes what the judge
// compares with, which is not only the new checksum.
func TestAnAnswerAboutOneDownloadIsNoneAboutAnother(t *testing.T) {
	t.Parallel()

	judge := &fakeJudge{}
	resolver := resolverOfTool(judge)
	hosted := facts.LockedArtifact{File: "Dockerfile", Line: 9, URL: hostedFile, Checksum: "sha256:cc", OldChecksum: "sha256:dd"}
	otherOld := hosted
	otherOld.OldChecksum = "sha256:ee"
	fromBefore := imageUpdate(hosted)
	fromBefore.OldVersion = "1.2.2"
	for index, update := range []facts.Update{imageUpdate(hosted), imageUpdate(otherOld), fromBefore, imageUpdate(hosted)} {
		if _, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge); err != nil || len(judge.asked) != min(index+1, 3) {
			t.Errorf("update %d: asked %d times, %v", index, len(judge.asked), err)
		}
	}
}

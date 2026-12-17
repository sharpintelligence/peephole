package replay

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	webAddress = "https://github.com/"
	trialMerge = "0000000000000000000000000000000000000000"
)

var errNotRecorded = errors.New("not recorded in the case")

// playback answers everything peephole asks about a change from the case. It
// never reaches a network.
type playback struct {
	recorded *Case
	used     map[string]bool
	missing  []string
	ledger   map[facts.UpdateKey][]facts.LedgerEntry
}

func newPlayback(recorded *Case) *playback {
	return &playback{recorded: recorded, used: map[string]bool{}, ledger: map[facts.UpdateKey][]facts.LedgerEntry{}}
}

func (p *playback) lacks(format string, values ...any) error {
	text := fmt.Sprintf(format, values...)
	p.missing = append(p.missing, text)
	return fmt.Errorf("%w: %s", errNotRecorded, text)
}

// complaint names what was asked for and not recorded, or recorded and never
// asked for. Either means that the case does not describe its change.
func (p *playback) complaint() error {
	problems := p.missing
	for index, release := range p.recorded.Releases {
		if !p.used[releaseKey(index)] {
			problems = append(problems, fmt.Sprintf("the change does not move to %s %s, which releases lists", release.Package, release.Version))
		}
	}
	for index, scan := range p.recorded.scans {
		if !p.used[scanKey(index)] {
			problems = append(problems, "the change does not have the images of the scan of "+scan.Image)
		}
	}
	for _, note := range p.recorded.ReleaseNotes {
		if key := noteKey(note.Repository, note.Tag); !p.used[key] {
			problems = append(problems, "nothing asks for the release notes of "+key)
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

func releaseKey(index int) string {
	return fmt.Sprintf("release %d", index)
}

func noteKey(repository, tag string) string {
	return repository + " " + tag
}

func (p *playback) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	pull := p.recorded.PullRequest
	mergeable := !pull.Conflicts
	headRepository := pull.Head.Repository
	if headRepository == "" {
		headRepository = pull.Repository
	}
	return github.PullRequest{
		Number: pull.Number, Title: pull.Title, Description: pull.Description, URL: fmt.Sprintf("%s%s/pull/%d", webAddress, pull.Repository, pull.Number),
		Open: true, Draft: pull.Draft, Mergeable: &mergeable, Author: facts.Account(pull.Author),
		HeadSHA: pull.Head.SHA, HeadBranch: pull.Head.Name, HeadRepository: headRepository,
		BaseSHA: pull.Base.SHA, BaseBranch: pull.Base.Name, BaseRepository: pull.Repository, DefaultBranch: pull.DefaultBranch,
		Commits: len(p.recorded.Commits), ChangedFiles: len(p.recorded.changed),
	}, nil
}

func (p *playback) Compare(context.Context, string, string, string) (github.Comparison, error) {
	comparison := github.Comparison{MergeBase: p.recorded.PullRequest.Base.SHA, Files: p.recorded.changes()}
	for _, commit := range p.recorded.Commits {
		comparison.Commits = append(comparison.Commits, facts.Commit{SHA: commit.SHA, Verified: commit.Verified, Origin: commit.SignedBy, Author: commit.AuthorID})
	}
	return comparison, nil
}

// Tree lists the files the change touches, which are the only ones looked up.
func (p *playback) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	var entries []github.TreeEntry
	for _, file := range p.recorded.changed {
		entry := github.TreeEntry{Path: file.Path, Mode: file.oldMode, SHA: blobOf(p.recorded.before[file.Path])}
		if commit == p.recorded.PullRequest.Head.SHA {
			entry.Mode, entry.SHA = file.newMode, blobOf(p.recorded.files.files[file.Path])
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (p *playback) Blob(_ context.Context, _, sha string) ([]byte, error) {
	for _, contents := range []map[string]string{p.recorded.files.files, p.recorded.before} {
		for _, content := range contents {
			if blobOf(content) == sha {
				return []byte(content), nil
			}
		}
	}
	return nil, p.lacks("a file before the change whose diff is missing; add it to %s", BeforeName)
}

func (p *playback) Pushes(context.Context, string, string) ([]facts.Push, error) {
	var pushes []facts.Push
	for _, push := range p.recorded.Pushes {
		pushes = append(pushes, facts.Push{Actor: facts.Account(push.Actor), Action: push.Action, After: push.After, At: push.At})
	}
	return pushes, nil
}

func (p *playback) Checks(context.Context, string, string) ([]facts.Check, error) {
	var checks []facts.Check
	for _, check := range p.recorded.Checks {
		checks = append(checks, facts.Check(check))
	}
	return checks, nil
}

func (p *playback) find(update facts.Update) (Release, error) {
	for index, release := range p.recorded.Releases {
		same := release.Datasource == update.Datasource && release.Package == update.Package && release.Version == update.NewVersion
		if same && (release.Digest == "" || release.Digest == update.NewDigest) {
			p.used[releaseKey(index)] = true
			return release, nil
		}
	}
	return Release{}, p.lacks("releases has no entry for %s %s %s %s", update.Datasource, update.Package, update.NewVersion, update.NewDigest)
}

func (p *playback) Resolve(_ context.Context, update facts.Update, _ time.Duration) (facts.Release, error) {
	release, err := p.find(update)
	if err != nil {
		return facts.Release{Availability: facts.Unreachable}, err
	}
	return facts.Release{
		Availability: release.Availability, Source: release.URL, CheckedAt: p.recorded.AsOf, PublishedAt: release.PublishedAt,
		Content: upstream.CompareDigest(update.NewDigest, release.Serves), ServedDigest: release.Serves, Gone: release.Gone,
		Withdrawn: release.Withdrawn, SupersededBy: release.SupersededBy,
	}, nil
}

// Observe adds what the registry serves at the moment of the case to what
// peephole saw before, like a poll does.
func (p *playback) Observe(_ context.Context, update facts.Update, answer facts.Observation) error {
	release, err := p.find(update)
	if err != nil {
		return err
	}
	content := cmp.Or(answer.Digest, facts.VersionMissing)
	at := p.recorded.AsOf.Add(-answer.Age)
	current := facts.LedgerEntry{Content: content, FirstSeenAt: at, LastSeenAt: at, PushedAt: answer.PushedAt}
	var entries []facts.LedgerEntry
	for _, seen := range release.Sightings {
		if seen.Digest == content {
			current.FirstSeenAt = seen.FirstSeenAt
			if current.PushedAt == nil {
				current.PushedAt = seen.PushedAt
			}
			continue
		}
		entries = append(entries, facts.LedgerEntry{Content: seen.Digest, FirstSeenAt: seen.FirstSeenAt, LastSeenAt: seen.LastSeenAt, PushedAt: seen.PushedAt})
	}
	p.ledger[update.Key()] = append(entries, current)
	return nil
}

// Sightings implements controller.Ledger.
func (p *playback) Sightings(_ context.Context, update facts.Update) (facts.Sightings, error) {
	return facts.SightingsIn(p.ledger[update.Key()], update.NewDigest, update.OldDigest), nil
}

func (p *playback) Archive(context.Context, string, string) ([]byte, error) {
	return p.recorded.files.archive, nil
}

func (p *playback) Public(_ context.Context, _, source string) (bool, error) {
	return !slices.Contains(p.recorded.PrivateSources, source), nil
}

func (p *playback) Tags(_ context.Context, _, source, prefix string) ([]github.Tag, error) {
	var tags []github.Tag
	add := func(repository, tag string) {
		if repository == source && strings.HasPrefix(tag, prefix) {
			tags = append(tags, github.Tag{Name: tag})
		}
	}
	for _, note := range p.recorded.ReleaseNotes {
		add(note.Repository, note.Tag)
	}
	for _, bare := range p.recorded.BareTags {
		add(bare.Repository, bare.Tag)
	}
	return tags, nil
}

func (p *playback) Release(_ context.Context, _, source, tag string) (github.Release, error) {
	for _, note := range p.recorded.ReleaseNotes {
		if note.Repository == source && note.Tag == tag {
			p.used[noteKey(source, tag)] = true
			return github.Release{Tag: note.Tag, PublishedAt: &note.PublishedAt, URL: note.URL, Body: note.Text}, nil
		}
	}
	return github.Release{}, github.ErrNotFound
}

func (p *playback) BranchHead(context.Context, string, string) (string, error) {
	return p.recorded.PullRequest.Base.SHA, nil
}

// MergeCommit stands for the trial merge. The base branch has not moved in a
// case, so the merge has the files of the head commit.
func (p *playback) MergeCommit(context.Context, string, int) (github.MergeCommit, error) {
	pull := p.recorded.PullRequest
	return github.MergeCommit{SHA: trialMerge, Base: pull.Base.SHA, Head: pull.Head.SHA}, nil
}

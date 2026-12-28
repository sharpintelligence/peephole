package advisory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/usage"
)

const (
	enricherName       = "image scan"
	reasonNotAnImage   = "only container images are scanned"
	maxRememberedFiles = 500
	reasonNoAnswer     = "the result of the image scan could not be read"
)

// UnscannedError says why an update has no result. Reason is shown to people
// and must not change from one attempt to the next. Final means that no later
// attempt can succeed.
type UnscannedError struct {
	Reason string
	Final  bool
}

// Error implements error.
func (e *UnscannedError) Error() string {
	return e.Reason
}

// Scan is the result for one update.
type Scan struct {
	Scanner   string
	ScannedAt time.Time
	DataFrom  time.Time
	Images    []Image
	// NotOffered names wanted platforms that neither image has.
	NotOffered []string
}

// Source returns the scan of the old and the new image of an update. Any
// error means that the update is unscanned.
type Source interface {
	Scan(ctx context.Context, update facts.Update) (Scan, error)
}

// Enricher adds an advisory report to a snapshot. Every update gets an entry, with the reason if it has no result.
type Enricher struct {
	Images Source
	Files  Files
	Logger *slog.Logger

	contents map[fileVersion][]byte
}

// Files reads git objects of the repository a change belongs to.
type Files interface {
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
}

type fileVersion struct {
	repository string
	path       string
	commit     string
}

// Name says what is missing when Enrich fails.
func (e *Enricher) Name() string {
	return enricherName
}

// Enrich looks up every update that has no entry yet. A missing scan leaves
// that update unscanned.
// It fails if ctx ended or a file of the repository cannot be read.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	report := &facts.AdvisoryReport{}
	var failed []facts.FailedStep
	for _, update := range snapshot.Updates {
		if known, found := snapshot.Advisories.For(update); found {
			report.Updates = append(report.Updates, known)
			continue
		}
		entry := facts.UpdateAdvisories{Update: update.Key()}
		scan, err := e.scan(ctx, update)
		var unscanned *UnscannedError
		switch {
		case err == nil:
			found := Compare(scan.Images)
			entry.Scanner, entry.ScannedAt, entry.DataFrom = scan.Scanner, scan.ScannedAt, scan.DataFrom
			entry.Balances, entry.Changes = found.Balances, Changes(scan.Images)
			if update.OnlyDigest() {
				entry.Rebuild = JudgeRebuild(scan.Images)
			}
			entry.Fixed, entry.Introduced, entry.Unchanged = found.Fixed, found.Introduced, found.Unchanged
			entry.Lost, entry.Unreadable, entry.NotJudged = found.Lost, found.Unreadable, found.NotJudged
			for _, platform := range scan.NotOffered {
				entry.NotJudged = append(entry.NotJudged, platform+", because neither image is offered for it")
			}
			if err := e.findUses(ctx, snapshot.Subject, update, scan.Images, &entry); err != nil {
				return err
			}
		case ctx.Err() != nil:
			return err
		case errors.As(err, &unscanned):
			entry.Unscanned, entry.Final = unscanned.Reason, unscanned.Final
			if !unscanned.Final {
				failed = append(failed, facts.FailedStep{Step: "image scan of " + update.Package + " " + update.NewVersion, Cause: unscanned.Reason})
			}
		default:
			e.Logger.WarnContext(ctx, "image scan not read", "package", update.Package, "error", err)
			entry.Unscanned = reasonNoAnswer
			failed = append(failed, facts.FailedStep{Step: "image scan of " + update.Package + " " + update.NewVersion, Cause: reasonNoAnswer})
		}
		report.Updates = append(report.Updates, entry)
	}
	snapshot.Advisories, snapshot.FailedSteps = report, append(snapshot.FailedSteps, failed...)
	return nil
}

func (e *Enricher) scan(ctx context.Context, update facts.Update) (Scan, error) {
	if update.Datasource != facts.Container {
		return Scan{}, &UnscannedError{Reason: reasonNotAnImage, Final: true}
	}
	return e.Images.Scan(ctx, update)
}

// findUses checks whether the repository or the image itself starts a program that is gone.
func (e *Enricher) findUses(ctx context.Context, subject facts.Subject, update facts.Update, images []Image, entry *facts.UpdateAdvisories) error {
	gone := map[string]bool{}
	for _, image := range images {
		if image.Programs == nil {
			continue
		}
		for _, program := range image.Programs.Gone {
			gone[program] = true
		}
		if program := image.Programs.MissingAtStart; program != "" {
			entry.Broken = append(entry.Broken, fmt.Sprintf("the new image for %s does not have %s, which its own entrypoint or command starts", image.Platform, program))
		}
	}
	if len(gone) == 0 {
		return nil
	}
	for _, path := range update.Files {
		content, err := e.read(ctx, fileVersion{repository: subject.Repository, path: path, commit: subject.HeadSHA})
		if err != nil {
			return err
		}
		found := usage.Find(path, content, update.Package, slices.Collect(maps.Keys(gone)))
		for _, use := range found.Uses {
			entry.Broken = append(entry.Broken, fmt.Sprintf("the new image does not have %s any more, which %s names in %s", use.Program, path, use.Place))
		}
		for _, use := range found.NotUnderstood {
			entry.NotJudged = append(entry.NotJudged, fmt.Sprintf("what %s starts with %s in %s", path, use.Program, use.Place))
		}
		for _, use := range found.Unclear {
			entry.NotJudged = append(entry.NotJudged, fmt.Sprintf("whether %s installs %s, which it names in %s and the new image does not have any more", path, use.Program, use.Place))
		}
		if !found.Known {
			entry.NotJudged = append(entry.NotJudged, "whether anything needs the programs that are gone, because "+path+" does not show how the image is started")
		}
	}
	return nil
}

func (e *Enricher) read(ctx context.Context, wanted fileVersion) ([]byte, error) {
	if content, known := e.contents[wanted]; known {
		return content, nil
	}
	tree, err := e.Files.Tree(ctx, wanted.repository, wanted.commit)
	if err != nil {
		return nil, err
	}
	position := slices.IndexFunc(tree, func(entry github.TreeEntry) bool { return entry.Path == wanted.path && entry.Regular() })
	if position < 0 {
		return nil, fmt.Errorf("%w: %s is not a file", github.ErrIncomplete, wanted.path)
	}
	content, err := e.Files.Blob(ctx, wanted.repository, tree[position].SHA)
	if err != nil {
		return nil, err
	}
	if e.contents == nil || len(e.contents) >= maxRememberedFiles {
		e.contents = map[fileVersion][]byte{}
	}
	e.contents[wanted] = content
	return content, nil
}

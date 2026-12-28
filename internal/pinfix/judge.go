package pinfix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
)

const (
	maxConfirmed      = 1000
	confirmedLifetime = 24 * time.Hour
)

// Judge says whether the checksums that an update wrote for downloads outside
// GitHub are the ones that Resolver would have written. It adds conditions to
// those of Resolver and no way around one: the host must be listed in
// Resolver.Hosts for the repository and the release of the update, and
// Resolver.Keys must have keys of that repository, whose signatures were
// verified. CredentialRepository is the watched repository whose credential
// reads the releases.
type Judge struct {
	Resolver             Resolver
	CredentialRepository string
	Logger               *slog.Logger

	mutex     sync.Mutex
	confirmed map[string]time.Time
}

// JudgeDownloads returns nothing if every one of the files is confirmed, and
// otherwise what is wrong with the first that is not. An error means that the
// answer is not known yet, because of a failure that can pass by itself. Its
// text can be shown in public too, and errors.Is and errors.As find the cause. A
// confirmed file is not downloaded again for a day, unless its release or the
// one before it changes in any way.
func (j *Judge) JudgeDownloads(ctx context.Context, update facts.Update, files []facts.LockedArtifact) (problem string, err error) {
	if len(files) == 0 || update.Tool == nil {
		return "no download was given to compare", nil
	}
	releases := map[Download]github.Release{}
	for _, file := range files {
		if err := j.confirm(ctx, update, file, releases); err != nil {
			if Transient(err) || ctx.Err() != nil {
				return "", fmt.Errorf("%s line %d: %w", file.File, file.Line, j.unread(ctx, err))
			}
			return fmt.Sprintf("line %d of %s: %s", file.Line, file.File, j.refusalText(ctx, err)), nil
		}
	}
	return "", nil
}

func (j *Judge) confirm(ctx context.Context, update facts.Update, file facts.LockedArtifact, releases map[Download]github.Release) error {
	host, _, err := ParseHosted(file.URL)
	if err != nil {
		return err
	}
	project, listed := j.Resolver.Hosts[host]
	if !listed {
		return refuse("the configuration does not list %s", host)
	}
	if !strings.EqualFold(project.Repository, update.Package) {
		return refuse("the configuration lists %s for %s and not for %s", host, project.Repository, update.Package)
	}
	if _, listed := j.Resolver.keysOf(project.Repository); !listed {
		return refuse("the configuration lists no keys of %s", project.Repository)
	}
	from, to := facts.ToolVersion(update.OldVersion), facts.ToolVersion(update.NewVersion)
	tag, err := project.tagFor(to)
	if err != nil {
		return err
	}
	if tag != update.Tool.Tag(to) {
		return refuse("the configuration and the policy give the release of %s different tags", project.Repository)
	}
	before, err := project.tagFor(from)
	if err != nil {
		return err
	}
	key := []any{project.Repository, file.URL, file.OldChecksum, file.Checksum, from, to}
	for _, tag := range []string{before, tag} {
		release, err := j.Resolver.release(ctx, j.CredentialRepository, Download{Repository: project.Repository, Tag: tag}, releases)
		if err != nil {
			return err
		}
		key = append(key, release)
	}
	known, err := digestOf(key)
	if err != nil {
		return err
	}
	if j.remembers(known) {
		return nil
	}
	only := j.Resolver
	only.Hosts = map[string]Host{host: project}
	stale := Stale{Path: file.File, Variable: update.Tool.Argument, From: from, To: to}
	pin := Pin{Line: file.Line, Sum: strings.TrimPrefix(file.OldChecksum, digestPrefix), URL: file.URL, Previous: strings.ReplaceAll(file.URL, to, from)}
	evidence, err := only.resolvePin(ctx, j.CredentialRepository, stale, pin, releases)
	if err != nil {
		return err
	}
	if err := confirms(evidence, host, Download{Repository: project.Repository, Tag: tag}, file); err != nil {
		return err
	}
	j.remember(known)
	return nil
}

// confirms compares what Resolver found with what the update wrote.
func confirms(evidence Evidence, host string, release Download, file facts.LockedArtifact) error {
	switch {
	case evidence.Host != host || evidence.Pin.URL != file.URL || evidence.Download.Repository != release.Repository || evidence.Download.Tag != release.Tag:
		return refuse("the answer is about another download than %s", file.URL)
	case len(evidence.Keys) == 0:
		return fmt.Errorf("%w: no signature of the project was verified for %s", ErrSignature, file.URL)
	case digestPrefix+evidence.New != file.Checksum:
		return fmt.Errorf("%w: the project states and signs %s for %s", ErrMismatch, evidence.New, file.URL)
	}
	return nil
}

func digestOf(parts []any) (string, error) {
	encoded, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func (j *Judge) remembers(key string) bool {
	j.mutex.Lock()
	defer j.mutex.Unlock()
	at, known := j.confirmed[key]
	return known && j.Resolver.Now().Sub(at) < confirmedLifetime
}

func (j *Judge) remember(key string) {
	j.mutex.Lock()
	defer j.mutex.Unlock()
	if j.confirmed == nil || len(j.confirmed) >= maxConfirmed {
		j.confirmed = map[string]time.Time{}
	}
	j.confirmed[key] = j.Resolver.Now()
}

// unreadError keeps the text of its cause out of public.
type unreadError struct {
	cause error
}

func (e unreadError) Error() string {
	return "a release or a file could not be read, and the log of peephole says why"
}

func (e unreadError) Unwrap() error { return e.cause }

// unread logs a failure that can name an address that a host redirected to, and
// returns an error that does not repeat it.
func (j *Judge) unread(ctx context.Context, err error) error {
	j.Logger.WarnContext(ctx, "a download outside GitHub could not be judged", "error", err)
	return unreadError{cause: err}
}

// refusalText is what a refusal says in public. Only what is known to name
// nothing but public releases and downloads is repeated.
func (j *Judge) refusalText(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, guardedhttp.ErrRefused):
		return refusedAddress
	case refusesCommit(err):
		return err.Error()
	}
	return j.unread(ctx, err).Error()
}

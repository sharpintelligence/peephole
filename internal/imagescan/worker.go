package imagescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/registry"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	idleWait        = 30 * time.Second
	measureInterval = 250 * time.Millisecond
	callTimeout     = 2 * time.Minute
	maxJobBytes     = 64 << 10

	privateDirectory = 0o700
)

// Errors a Scanner returns to say why it has no result. Any other error counts as ScannerFailed.
var (
	ErrNoPackages        = errors.New("no package was recognised in the image")
	ErrUnsupportedSystem = errors.New("no vulnerability data for the distribution")
	ErrExpiredSystem     = errors.New("the distribution is out of support")
	ErrDatabaseOutdated  = errors.New("the vulnerability database is too old")

	errPull          = errors.New("pull failed")
	errRefused       = errors.New("peephole refused the request")
	errTooMuchSpace  = errors.New("the image needs too much space")
	errScanTimeout   = errors.New("the scan took too long")
	errPlatformsVary = errors.New("the images are for different platforms")
)

// Scanner finds known vulnerabilities in an image. It is the only part that
// knows which tools are used.
type Scanner interface {
	// Name names the tools and their versions.
	Name() string
	// Prepare updates the vulnerability database and returns when it was
	// built. It fails with ErrDatabaseOutdated if that was before notBefore.
	Prepare(ctx context.Context, notBefore time.Time) (time.Time, error)
	// Scan reads an image in the OCI layout. Everything it writes goes below scratch.
	Scan(ctx context.Context, layout, scratch string) (Scanned, error)
}

// Scanned is what a Scanner found. SystemProblem is ErrUnsupportedSystem or
// ErrExpiredSystem if the findings are incomplete. Files is nil if the
// scanner does not list them.
type Scanned struct {
	advisory.Contents
	SystemProblem error
	Files         *rootfs.Image
}

// Registry downloads images.
type Registry interface {
	Resolve(ctx context.Context, name, digest string, platforms []string) ([]registry.Image, error)
	Download(ctx context.Context, image registry.Image, directory string) error
}

// Worker asks peephole for scans and answers them one at a time.
type Worker struct {
	Server        string
	Token         string
	HTTP          *http.Client
	Registry      Registry
	Scanner       Scanner
	WorkDirectory string
	// MaxWorkBytes limits what one scan may write to WorkDirectory.
	MaxWorkBytes int64
	Timeout      time.Duration
	Logger       *slog.Logger
}

// DefaultTimeout leaves time to deliver the result before the claim ends.
const DefaultTimeout = claimLifetime - 10*time.Minute

// Run works until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	for ctx.Err() == nil {
		worked, err := w.Once(ctx)
		if err != nil && ctx.Err() == nil {
			w.Logger.ErrorContext(ctx, "scan not delivered", "error", err)
		}
		if worked && err == nil {
			continue
		}
		timer := time.NewTimer(idleWait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// Once handles at most one scan and reports whether there was one.
func (w *Worker) Once(ctx context.Context) (bool, error) {
	var job Job
	status, err := w.call(ctx, claimPath, nil, &job)
	if err != nil || status == http.StatusNoContent {
		return false, err
	}
	started := time.Now()
	w.Logger.InfoContext(ctx, "scan started", "job", job.ID, "image", job.Image, "old", job.OldDigest, "new", job.NewDigest)
	report, err := w.scan(ctx, job)
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	result := Result{ID: job.ID, Claim: job.Claim, Target: job.Target, Report: report}
	if err != nil {
		result.Failure = failureOf(err)
		w.Logger.WarnContext(ctx, "scan failed", "job", job.ID, "failure", result.Failure, "seconds", time.Since(started).Seconds(), "error", err)
	} else {
		w.Logger.InfoContext(ctx, "scan finished", "job", job.ID, "seconds", time.Since(started).Seconds(), "platforms", len(report.Images))
	}
	status, err = w.call(ctx, resultPath, result, nil)
	if status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity {
		result.Report, result.Failure = nil, ResultNotAccepted
		_, retryErr := w.call(ctx, resultPath, result, nil)
		err = errors.Join(err, retryErr)
	}
	return true, err
}

func failureOf(err error) Failure {
	for _, known := range []struct {
		cause   error
		failure Failure
	}{
		{errScanTimeout, TimedOut},
		{errTooMuchSpace, TooLarge},
		{registry.ErrTooLarge, TooLarge},
		{registry.ErrUnsupported, UnknownFormat},
		{ErrNoPackages, NoPackages},
		{ErrUnsupportedSystem, UnsupportedSystem},
		{ErrExpiredSystem, ExpiredSystem},
		{ErrDatabaseOutdated, DatabaseOutdated},
		{errPlatformsVary, PlatformsDiffer},
		{errPull, PullFailed},
	} {
		if errors.Is(err, known.cause) {
			return known.failure
		}
	}
	return ScannerFailed
}

func (w *Worker) scan(ctx context.Context, job Job) (report *Report, err error) {
	directory, err := os.MkdirTemp(w.WorkDirectory, "scan-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(directory)) }()
	ctx, cancel := context.WithTimeoutCause(ctx, w.Timeout, errScanTimeout)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go w.limitSpace(ctx, directory, stop)

	report, err = w.compare(ctx, job, directory)
	if cause := context.Cause(ctx); cause != nil {
		return nil, errors.Join(cause, err)
	}
	return report, err
}

func (w *Worker) limitSpace(ctx context.Context, directory string, stop context.CancelCauseFunc) {
	ticker := time.NewTicker(measureInterval)
	defer ticker.Stop()
	for {
		if usedSpace(directory) > w.MaxWorkBytes {
			stop(errTooMuchSpace)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func usedSpace(directory string) int64 {
	var total int64
	_ = filepath.WalkDir(directory, func(_ string, entry fs.DirEntry, walkErr error) error {
		if walkErr == nil && entry.Type().IsRegular() {
			if information, err := entry.Info(); err == nil {
				total += information.Size()
			}
		}
		return nil
	})
	return total
}

func (w *Worker) compare(ctx context.Context, job Job, directory string) (*Report, error) {
	builtAt, err := w.Scanner.Prepare(ctx, job.DatabaseNotBefore)
	if err != nil {
		return nil, err
	}
	before, err := w.Registry.Resolve(ctx, job.Image, job.OldDigest, job.Platforms)
	if err != nil {
		return nil, fmt.Errorf("%w: old image: %w", errPull, err)
	}
	after, err := w.Registry.Resolve(ctx, job.Image, job.NewDigest, job.Platforms)
	if err != nil {
		return nil, fmt.Errorf("%w: new image: %w", errPull, err)
	}
	if len(before) == 0 || !slices.EqualFunc(before, after, func(first, second registry.Image) bool { return first.Platform == second.Platform }) {
		return nil, errPlatformsVary
	}
	report := &Report{Scanner: w.Scanner.Name(), DatabaseBuiltAt: builtAt}
	for index := range before {
		platform := before[index].Platform
		old, err := w.scanImage(ctx, before[index], directory)
		if err != nil {
			return nil, fmt.Errorf("old image for %s: %w", platform, err)
		}
		current, err := w.scanImage(ctx, after[index], directory)
		if err == nil {
			err = current.SystemProblem
		}
		if err != nil {
			return nil, fmt.Errorf("new image for %s: %w", platform, err)
		}
		report.Images = append(report.Images, describe(platform, old, current))
	}
	for _, wanted := range job.Platforms {
		if !scans(report.Images, wanted) {
			report.NotOffered = append(report.NotOffered, wanted)
		}
	}
	return report, nil
}

// describe keeps an old image whose distribution has no complete data:
// missing findings there can only make more look introduced.
func describe(platform string, old, current Scanned) advisory.Image {
	old.SystemUnsupported = old.SystemProblem != nil
	image := advisory.Image{Platform: platform, Old: old.Contents, New: current.Contents}
	if old.Files != nil && current.Files != nil {
		image.Programs = &advisory.Programs{Gone: rootfs.Gone(old.Files, current.Files), MissingAtStart: rootfs.MissingAtStart(old.Files, current.Files)}
	}
	return image
}

func (w *Worker) scanImage(ctx context.Context, image registry.Image, directory string) (scanned Scanned, err error) {
	own, err := os.MkdirTemp(directory, "image-")
	if err != nil {
		return Scanned{}, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(own)) }()
	layout, scratch := filepath.Join(own, "layout"), filepath.Join(own, "scratch")
	if err := os.Mkdir(scratch, privateDirectory); err != nil {
		return Scanned{}, err
	}
	if err := w.Registry.Download(ctx, image, layout); err != nil {
		return Scanned{}, fmt.Errorf("%w: %w", errPull, err)
	}
	scanned, err = w.Scanner.Scan(ctx, layout, scratch)
	scanned.Packages, scanned.Findings = uniquePackages(scanned.Packages), unique(scanned.Findings)
	return scanned, err
}

func uniquePackages(packages []advisory.Package) []advisory.Package {
	seen := map[advisory.Package]bool{}
	return slices.DeleteFunc(packages, func(entry advisory.Package) bool {
		repeated := seen[entry]
		seen[entry] = true
		return repeated
	})
}

func unique(findings []advisory.Finding) []advisory.Finding {
	seen := map[string]bool{}
	return slices.DeleteFunc(findings, func(finding advisory.Finding) bool {
		key := strings.Join(append([]string{finding.ID, finding.Package, string(finding.Severity), string(finding.Fix), strconv.FormatBool(finding.Exploited)}, finding.Aliases...), "\x00")
		repeated := seen[key]
		seen[key] = true
		return repeated
	})
}

func (w *Worker) call(ctx context.Context, path string, in, out any) (int, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(w.Server, "/")+path, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+w.Token)
	request.Header.Set("Content-Type", jsonType)
	response, err := w.HTTP.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusNoContent:
		return response.StatusCode, nil
	case http.StatusOK:
		if out == nil {
			return response.StatusCode, nil
		}
		return response.StatusCode, json.NewDecoder(io.LimitReader(response.Body, maxJobBytes)).Decode(out)
	default:
		return response.StatusCode, fmt.Errorf("%w: %s answered %d", errRefused, path, response.StatusCode)
	}
}

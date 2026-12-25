package imagescan_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/imagescan/anchore"
	"github.com/sharpintelligence/peephole/internal/programtest"
	"github.com/sharpintelligence/peephole/internal/registry"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

type fakeScanner struct {
	prepareErr error
	scan       func(ctx context.Context, layout, scratch string) (imagescan.Scanned, error)
}

func (fakeScanner) Name() string { return "fake 1" }

func (s fakeScanner) Prepare(context.Context, time.Time) (time.Time, error) {
	return now, s.prepareErr
}

func (s fakeScanner) Scan(ctx context.Context, layout, scratch string) (imagescan.Scanned, error) {
	return s.scan(ctx, layout, scratch)
}

type fakeImages struct {
	old, new    []registry.Image
	resolveErr  map[string]error
	downloadErr error
}

func (f *fakeImages) Resolve(_ context.Context, _, digest string, _ []string) ([]registry.Image, error) {
	if digest == target().OldDigest {
		return f.old, f.resolveErr["old"]
	}
	return f.new, f.resolveErr["new"]
}

func (f *fakeImages) Download(_ context.Context, image registry.Image, directory string) error {
	if f.downloadErr != nil {
		return f.downloadErr
	}
	return os.WriteFile(directory, []byte(image.Platform), 0o600)
}

func found(id string) advisory.Finding {
	return advisory.Finding{ID: id, Severity: facts.High, Fix: facts.NoFix, Package: "deb:openssl"}
}

func contents(findings ...advisory.Finding) imagescan.Scanned {
	openssl := advisory.Package{Name: "deb:openssl", Version: "3.0", Origin: "openssl"}
	files := rootfs.New(rootfs.Config{Entrypoint: []string{"/app"}})
	files.AddFile("/app", true)
	return imagescan.Scanned{Contents: advisory.Contents{Packages: []advisory.Package{openssl, openssl}, Findings: findings}, Files: files}
}

func withProblem(problem error) imagescan.Scanned {
	scanned := contents()
	scanned.Findings, scanned.SystemProblem, scanned.Files = []advisory.Finding{}, problem, nil
	return scanned
}

func newWorker(t *testing.T, server *api) (worker *imagescan.Worker, scanner *fakeScanner, images *fakeImages) {
	t.Helper()
	listening := httptest.NewServer(server)
	t.Cleanup(listening.Close)
	both := []registry.Image{{Platform: "linux/amd64"}, {Platform: "linux/arm64"}}
	images = &fakeImages{old: both, new: both, resolveErr: map[string]error{}}
	scanner = &fakeScanner{scan: func(_ context.Context, layout, _ string) (imagescan.Scanned, error) {
		platform, err := os.ReadFile(filepath.Clean(layout))
		return contents(found("CVE-1"), found("CVE-1"), found("CVE-"+strings.TrimPrefix(string(platform), "linux/"))), err
	}}
	worker = &imagescan.Worker{
		Server: listening.URL + "/", Token: server.token, HTTP: listening.Client(), Registry: images, Scanner: scanner,
		WorkDirectory: t.TempDir(), MaxWorkBytes: 1 << 20, Timeout: time.Minute, Logger: slog.New(slog.DiscardHandler),
	}
	return worker, scanner, images
}

func TestWorker(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, _, _ := newWorker(t, server)
	if worked, err := worker.Once(t.Context()); !worked || err != nil {
		t.Fatalf("worked %t, error %v", worked, err)
	}
	result := server.finished[0]
	if result.Failure != "" || result.Scanner != "fake 1" || !result.DatabaseBuiltAt.Equal(now) || len(result.Images) != 2 || len(result.Images[0].Old.Findings) != 2 || len(result.Images[1].New.Packages) != 1 || result.Images[0].Programs == nil {
		t.Errorf("result = %+v", result)
	}
	if left, err := os.ReadDir(worker.WorkDirectory); err != nil || len(left) != 0 {
		t.Errorf("%d files are left, error %v", len(left), err)
	}
	if worked, err := worker.Once(t.Context()); worked || err != nil {
		t.Errorf("an empty queue: worked %t, error %v", worked, err)
	}
}

func TestWorkerReportsWhyAnImageIsUnscanned(t *testing.T) {
	t.Parallel()

	type parts struct {
		worker  *imagescan.Worker
		scanner *fakeScanner
		images  *fakeImages
	}
	failsWith := func(err error) func(*parts) {
		return func(p *parts) {
			p.scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) { return imagescan.Scanned{}, err }
		}
	}
	scans := func(scanned imagescan.Scanned) func(*parts) {
		return func(p *parts) {
			p.scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) { return scanned, nil }
		}
	}
	for name, test := range map[string]struct {
		change func(*parts)
		want   imagescan.Failure
	}{
		"old image gone":         {func(p *parts) { p.images.resolveErr["old"] = errors.New("404") }, imagescan.PullFailed},
		"new image gone":         {func(p *parts) { p.images.resolveErr["new"] = errors.New("404") }, imagescan.PullFailed},
		"download breaks":        {func(p *parts) { p.images.downloadErr = registry.ErrCorrupt }, imagescan.PullFailed},
		"image too large":        {func(p *parts) { p.images.resolveErr["new"] = registry.ErrTooLarge }, imagescan.TooLarge},
		"not an image":           {func(p *parts) { p.images.resolveErr["new"] = registry.ErrUnsupported }, imagescan.UnknownFormat},
		"no wanted platform":     {func(p *parts) { p.images.old, p.images.new = nil, nil }, imagescan.PlatformsDiffer},
		"a platform disappeared": {func(p *parts) { p.images.new = p.images.new[:1] }, imagescan.PlatformsDiffer},
		"no packages":            {failsWith(imagescan.ErrNoPackages), imagescan.NoPackages},
		"unknown system":         {scans(withProblem(imagescan.ErrUnsupportedSystem)), imagescan.UnsupportedSystem},
		"expired system":         {scans(withProblem(imagescan.ErrExpiredSystem)), imagescan.ExpiredSystem},
		"scanner crashes":        {failsWith(errors.New("signal: killed")), imagescan.ScannerFailed},
		"database too old":       {func(p *parts) { p.scanner.prepareErr = imagescan.ErrDatabaseOutdated }, imagescan.DatabaseOutdated},
		"no work directory":      {func(p *parts) { p.worker.WorkDirectory = filepath.Join(p.worker.WorkDirectory, "missing") }, imagescan.ScannerFailed},
		"result breaks the rules": {func(p *parts) {
			p.scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) {
				return contents(found("")), nil
			}
		}, imagescan.ResultNotAccepted},
		"scan takes too long": {func(p *parts) {
			p.worker.Timeout = 10 * time.Millisecond
			p.scanner.scan = func(ctx context.Context, _, _ string) (imagescan.Scanned, error) {
				<-ctx.Done()
				return imagescan.Scanned{}, ctx.Err()
			}
		}, imagescan.TimedOut},
		"image unpacks without end": {func(p *parts) {
			p.scanner.scan = func(ctx context.Context, _, scratch string) (imagescan.Scanned, error) {
				if err := os.WriteFile(filepath.Join(scratch, "bomb"), make([]byte, 2<<20), 0o600); err != nil {
					return imagescan.Scanned{}, err
				}
				<-ctx.Done()
				return imagescan.Scanned{}, ctx.Err()
			}
		}, imagescan.TooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := newAPI()
			worker, scanner, images := newWorker(t, server)
			test.change(&parts{worker, scanner, images})
			worked, err := worker.Once(t.Context())
			if !worked || (err != nil) != (test.want == imagescan.ResultNotAccepted) {
				t.Errorf("worked %t, error %v", worked, err)
			}
			if len(server.finished) != 1 || server.finished[0].Failure != test.want || server.finished[0].Report != nil {
				t.Errorf("stored %+v, want %s", server.finished, test.want)
			}
		})
	}
}

func TestWorkerLogsWhatAFailedToolSays(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	fake := filepath.Join(directory, "syft")
	programtest.Write(t, fake, "#!/bin/sh\necho 'could not determine source' >&2\nexit 1\n")
	grype := filepath.Join(directory, "grype")
	programtest.Write(t, grype, "#!/bin/sh\necho '{\"built\": \""+now.Format(time.RFC3339)+"\", \"valid\": true}'\n")
	for name, syft := range map[string]string{"script": fake, "real Syft": os.Getenv(syftVariable)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if syft == "" {
				t.Skipf("%s is not set", syftVariable)
			}
			server := newAPI()
			worker, _, _ := newWorker(t, server)
			var logs bytes.Buffer
			worker.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
			worker.Scanner = &anchore.Scanner{Syft: syft, Grype: grype, DatabaseDirectory: directory, Logger: worker.Logger}
			if _, err := worker.Once(t.Context()); err != nil || len(server.finished) != 1 || server.finished[0].Failure != imagescan.ScannerFailed {
				t.Fatalf("error %v, finished %+v", err, server.finished)
			}
			if got := logs.String(); !strings.Contains(got, `"msg":"scan failed"`) || !strings.Contains(got, "could not determine source") {
				t.Errorf("log = %s", got)
			}
		})
	}
}

func TestWorkerKeepsAnOldImageWithoutCompleteData(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, scanner, _ := newWorker(t, server)
	calls := 0
	scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) {
		if calls++; calls%2 == 1 {
			return withProblem(imagescan.ErrExpiredSystem), nil
		}
		return contents(found("CVE-1")), nil
	}
	if _, err := worker.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	if image := server.finished[0].Images[0]; !image.Old.SystemUnsupported || image.New.SystemUnsupported || image.Programs != nil {
		t.Errorf("image = %+v", image)
	}
}

func TestWorkerStops(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, scanner, _ := newWorker(t, server)
	ctx, stop := context.WithCancel(t.Context())
	scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) {
		stop()
		return imagescan.Scanned{}, nil
	}
	worker.Run(ctx)
	if len(server.finished) != 0 {
		t.Errorf("stored %+v", server.finished)
	}
}

func TestWorkerSurvivesAServerThatFails(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]func(http.ResponseWriter){
		"refuses": func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusUnauthorized) },
		"redirects": func(writer http.ResponseWriter) {
			writer.Header().Set("Location", "https://elsewhere.example/")
			writer.WriteHeader(http.StatusFound)
		},
		"nonsense": func(writer http.ResponseWriter) { _, _ = io.WriteString(writer, "hello") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			worker, _, _ := newWorker(t, newAPI())
			broken := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { answer(writer) }))
			t.Cleanup(broken.Close)
			worker.Server = broken.URL
			worker.HTTP = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			if worked, err := worker.Once(t.Context()); worked || err == nil {
				t.Errorf("worked %t, error %v", worked, err)
			}
		})
	}
	for _, address := range []string{"http://127.0.0.1:1", "://"} {
		worker, _, _ := newWorker(t, newAPI())
		worker.Server = address
		ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
		worker.Run(ctx)
		stop()
	}
}

func TestWorkerNamesPlatformsThatAreNotOffered(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, scanner, images := newWorker(t, server)
	scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) { return contents(found("CVE-1")), nil }
	images.old, images.new = []registry.Image{{Platform: "linux/amd64/v3"}}, []registry.Image{{Platform: "linux/amd64/v3"}}
	if _, err := worker.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
	if report := server.finished[0].Report; report == nil || !slices.Equal(report.NotOffered, []string{"linux/arm64"}) {
		t.Errorf("report = %+v", report)
	}
}

func TestWorkerReportsFilesAndSettings(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, scanner, images := newWorker(t, server)
	images.old = []registry.Image{{Platform: "linux/amd64"}}
	images.new = images.old
	server.job.Platforms = []string{"linux/amd64"}
	long := strings.Repeat("x", 600)
	scans := 0
	scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) {
		scans++
		scanned := contents()
		scanned.Findings = []advisory.Finding{}
		version := fmt.Sprintf("3.%d", scans)
		scanned.Packages = []advisory.Package{{Name: "deb:openssl", Version: version}}
		scanned.Settings = []rootfs.Setting{
			{Path: []string{"config", "User"}, Value: `"app"`}, {Path: []string{"config", "Labels", "long"}, Value: long + version}, {Path: []string{"config", "Labels", "\u202e"}, Value: "1"},
		}
		for _, path := range []string{"/usr/bin/openssl", "/srv/a\tb", "/srv/plain"} {
			scanned.Files.Add(path, rootfs.Entry{Type: rootfs.Regular, Digest: version, Checksums: []string{version}})
		}
		scanned.Files.Own("/usr/bin/openssl", "deb:openssl", version)
		return scanned, nil
	}
	if worked, err := worker.Once(t.Context()); !worked || err != nil || len(server.finished) != 1 || server.finished[0].Failure != "" {
		t.Fatalf("worked %t, error %v, finished %+v", worked, err, server.finished)
	}
	image := server.finished[0].Images[0]
	files := image.Files
	if files == nil || files.Total != 2 || files.Replaced != 1 || files.Changed[1].Path != "/srv/plain" || !strings.HasPrefix(files.Changed[0].Path, `~"/srv/a\tb" sha256:`) {
		t.Errorf("files = %+v", files)
	}
	old, current := image.Old.Settings, image.New.Settings
	if len(old) != 3 || old[0].Value != `"app"` || old[1].Value == current[1].Value || len(old[1].Value) > 500 || !strings.HasPrefix(old[2].Path[2], `~"\u202e" sha256:`) {
		t.Errorf("settings = %v and %v", old, current)
	}
}

func TestWorkerLeavesOutWhatNobodyCouldRead(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, scanner, _ := newWorker(t, server)
	scans := 0
	scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) {
		scans++
		scanned := contents()
		scanned.Findings = []advisory.Finding{}
		scanned.Settings = []rootfs.Setting{}
		for index := range 2001 {
			scanned.Settings = append(scanned.Settings, rootfs.Setting{Path: []string{"config", "Env", strconv.Itoa(index)}, Value: "1"})
			scanned.Files.Add(fmt.Sprintf("/srv/%d-%d", scans, index), rootfs.Entry{Type: rootfs.Regular})
		}
		return scanned, nil
	}
	if _, err := worker.Once(t.Context()); err != nil || len(server.finished) != 1 || server.finished[0].Failure != "" {
		t.Fatalf("error %v, finished %+v", err, server.finished)
	}
	image := server.finished[0].Images[0]
	if image.New.Settings != nil || len(image.Files.Changed) != 2000 || image.Files.Total != 4002 {
		t.Errorf("%d settings, %d files of %d", len(image.New.Settings), len(image.Files.Changed), image.Files.Total)
	}
}

func TestDifferentTextsStayDifferentWhenTheyAreMadeLegible(t *testing.T) {
	t.Parallel()

	server := newAPI()
	worker, scanner, images := newWorker(t, server)
	images.old = []registry.Image{{Platform: "linux/amd64"}}
	images.new = images.old
	server.job.Platforms = []string{"linux/amd64"}
	hidden := "a\u202e"
	sum := sha256.Sum256([]byte(hidden))
	values := []string{hidden, `~"a\u202e" sha256:` + hex.EncodeToString(sum[:])}
	scanner.scan = func(context.Context, string, string) (imagescan.Scanned, error) {
		scanned := contents()
		scanned.Findings = []advisory.Finding{}
		scanned.Settings = []rootfs.Setting{{Path: []string{"config", "User"}, Value: values[0]}}
		values = values[1:]
		return scanned, nil
	}
	if _, err := worker.Once(t.Context()); err != nil || len(server.finished) != 1 || server.finished[0].Failure != "" {
		t.Fatalf("error %v, finished %+v", err, server.finished)
	}
	if image := server.finished[0].Images[0]; image.Old.Settings[0].Value == image.New.Settings[0].Value {
		t.Errorf("a text that imitates another is shown as it: %s", image.New.Settings[0].Value)
	}
}

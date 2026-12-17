package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/imagescan/anchore"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/registry"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	scanTokenCommand      = "scan-token"
	scanWorkerCommand     = "scan-worker"
	databaseDirectoryName = "vulnerability-database"
	staleScanPattern      = "scan-*"
	defaultMaxImageMiB    = 2048
	defaultMaxWorkMiB     = 10240
	bytesPerMiB           = 1 << 20
	privateDirectory      = 0o700
)

type workerSettings struct {
	server      string
	tokenFile   string
	directory   string
	syft        string
	grype       string
	maxImageMiB int64
	maxWorkMiB  int64
}

func runScanToken(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		return usageError(stderr, fmt.Sprintf("%s takes no arguments, got %s", scanTokenCommand, quoteAll(args)))
	}
	token, hash := imagescan.NewToken()
	return write(stdout, stderr, fmt.Sprintf("token for the scan worker: %s\nentry for scan.token_hashes: %s\n", token, hash))
}

func runScanWorker(ctx context.Context, args []string, stderr io.Writer) int {
	settings, err := parseWorkerSettings(args)
	if err != nil {
		return usageError(stderr, fmt.Sprintf("%s: %v", scanWorkerCommand, err))
	}
	worker, err := newWorker(ctx, settings, slog.New(slog.NewJSONHandler(stderr, nil)))
	if err != nil {
		return failure(stderr, err)
	}
	worker.Run(ctx)
	return ExitSuccess
}

func parseWorkerSettings(args []string) (workerSettings, error) {
	var settings workerSettings
	flags := flag.NewFlagSet(scanWorkerCommand, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&settings.server, "server", "", "")
	flags.StringVar(&settings.tokenFile, "token-file", "", "")
	flags.StringVar(&settings.directory, "work-dir", "", "")
	flags.StringVar(&settings.syft, "syft", "/usr/local/bin/syft", "")
	flags.StringVar(&settings.grype, "grype", "/usr/local/bin/grype", "")
	flags.Int64Var(&settings.maxImageMiB, "max-image-mib", defaultMaxImageMiB, "")
	flags.Int64Var(&settings.maxWorkMiB, "max-work-mib", defaultMaxWorkMiB, "")
	if err := flags.Parse(args); err != nil {
		return workerSettings{}, err
	}
	address, err := url.Parse(settings.server)
	switch {
	case flags.NArg() > 0:
		return workerSettings{}, fmt.Errorf("unexpected arguments %s", quoteAll(flags.Args()))
	case err != nil || address.Host == "" || address.User != nil || address.Scheme != "http" && address.Scheme != "https":
		return workerSettings{}, errors.New("--server needs an http or https URL")
	case settings.tokenFile == "" || settings.directory == "":
		return workerSettings{}, errors.New("--token-file and --work-dir are required")
	case settings.maxImageMiB <= 0 || settings.maxWorkMiB <= 0:
		return workerSettings{}, errors.New("size limits must be positive")
	}
	return settings, nil
}

func newWorker(ctx context.Context, settings workerSettings, logger *slog.Logger) (*imagescan.Worker, error) {
	token, err := os.ReadFile(filepath.Clean(settings.tokenFile))
	if err != nil {
		return nil, fmt.Errorf("read scan token: %w", err)
	}
	directory, err := filepath.Abs(settings.directory)
	if err != nil {
		return nil, err
	}
	database := filepath.Join(directory, databaseDirectoryName)
	if err := os.MkdirAll(database, privateDirectory); err != nil {
		return nil, err
	}
	leftovers, err := filepath.Glob(filepath.Join(directory, staleScanPattern))
	if err != nil {
		return nil, err
	}
	for _, leftover := range leftovers {
		if err := os.RemoveAll(leftover); err != nil {
			return nil, err
		}
	}
	scanner, err := anchore.New(ctx, settings.syft, settings.grype, database)
	if err != nil {
		return nil, err
	}
	downloads := guardedhttp.NewClient()
	downloads.Timeout = 0
	logger.InfoContext(ctx, "waiting for scans", "server", settings.server, "scanner", scanner.Name())
	return &imagescan.Worker{
		Server: settings.server, Token: strings.TrimSpace(string(token)),
		HTTP:     &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Registry: &registry.Client{HTTP: downloads, MaxImageBytes: settings.maxImageMiB * bytesPerMiB},
		Scanner:  scanner, WorkDirectory: directory, MaxWorkBytes: settings.maxWorkMiB * bytesPerMiB, Timeout: imagescan.DefaultTimeout, Logger: logger,
	}, nil
}

// enrichers lists what adds facts about a pull request. It is empty without a
// scan worker, and then every update is unscanned and holds.
func enrichers(settings *config.Config, rules *policy.Policy, files advisory.Files, database *store.Store, logger *slog.Logger) []controller.Enricher {
	if settings.Scan == nil {
		return nil
	}
	return []controller.Enricher{&advisory.Enricher{
		Images: &imagescan.Source{Scans: database, Platforms: settings.Scan.Platforms}, Files: files, Logger: logger,
		WantsSuccessor: func(repository string, update facts.Update) bool {
			return rules.WantsSuccessorScan(repository, update, time.Now())
		},
	}}
}

func withScanAPI(base http.Handler, settings *config.Config, rules *policy.Policy, database *store.Store, registry *metrics.Registry, logger *slog.Logger) http.Handler {
	if settings.Scan == nil {
		return base
	}
	scans := &imagescan.API{
		Queue: database, TokenHashes: settings.Scan.TokenHashes, MaxDatabaseAge: rules.MaxDatabaseAge(),
		Logger: logger, Metrics: registry, Now: time.Now,
	}
	routes := http.NewServeMux()
	routes.Handle("/", base)
	routes.Handle(imagescan.PathPrefix, scans.Handler())
	return routes
}

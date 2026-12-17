package cli

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/server"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const gitHubTimeout = 30 * time.Second

func runServe(ctx context.Context, args []string, stderr io.Writer, build buildinfo.Info) int {
	path, ok := configPath(args)
	if !ok {
		return usageError(stderr, fmt.Sprintf("%s needs %s <file>", serveCommand, configFlag))
	}
	settings, rules, err := config.Load(path)
	if err != nil {
		return failure(stderr, err)
	}
	if err := serve(ctx, settings, rules, slog.New(slog.NewJSONHandler(stderr, nil)), build); err != nil {
		return failure(stderr, err)
	}
	return ExitSuccess
}

func serve(ctx context.Context, settings *config.Config, rules *policy.Policy, logger *slog.Logger, build buildinfo.Info) error {
	databaseURL, err := os.ReadFile(filepath.Clean(settings.Database.URLFile))
	if err != nil {
		return fmt.Errorf("read database URL: %w", err)
	}
	database, err := store.Open(ctx, strings.TrimSpace(string(databaseURL)))
	if err != nil {
		return err
	}
	defer database.Close()
	applied, err := database.Migrate(ctx)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "database is ready", "applied_migrations", applied)

	gitHub, err := github.New(github.Options{APIURL: settings.GitHub.APIURL, Credentials: credentials(settings)})
	if err != nil {
		return err
	}
	registry := &metrics.Registry{}
	owner := rand.Text()
	watcher := controller.New(controller.Options{
		GitHub: gitHub, Store: database, Polls: database, Policy: rules, Verdicts: review.None{},
		Releases:  upstream.New(guardedhttp.NewClient(), upstream.DockerHub, time.Now),
		Enrichers: enrichers(settings), Repositories: settings.Repositories, Interval: settings.Interval(), Comment: settings.Comments.Enabled,
		Owner: owner, Build: build.Version + " " + build.Commit, Logger: logger, Metrics: registry, Now: time.Now,
	})
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", settings.Listen)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "watching in shadow mode", "listen", listener.Addr().String(), "repositories", settings.Repositories, "policy", rules.Digest(), "comments", settings.Comments.Enabled)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		watcher.Run(ctx)
	}()
	if settings.Report.Enabled {
		reporting := make(chan struct{})
		defer func() { <-reporting }()
		go func() {
			defer close(reporting)
			reporter(settings, database, gitHub, owner, logger).Run(ctx)
		}()
	}
	err = server.Serve(ctx, listener, server.Handler(database.Ping, registry))
	cancel()
	<-finished
	return err
}

func publisherFor(settings *config.Config, claims report.Claims, owner string, logger *slog.Logger) *report.Publisher {
	publisher := &report.Publisher{Claims: claims, Owner: owner, Logger: logger, IssueRepository: settings.Report.Issue.Repository}
	if settings.Report.Webhook.URL != "" {
		publisher.Webhook = &report.Webhook{URL: settings.Report.Webhook.URL, TokenFile: settings.Report.Webhook.TokenFile}
	}
	return publisher
}

func reportOptions(settings *config.Config, database *store.Store, delivery report.Delivery) report.Options {
	return report.Options{
		Source: database, Deployments: report.NoDeployments{}, Delivery: delivery, Repositories: settings.Repositories,
		PollInterval: settings.Interval(), ScanConfigured: len(enrichers(settings)) > 0, Now: time.Now,
	}
}

// enrichers lists the advisory scanners that add to what the controller
// knows about a pull request. Both the controller and the report read this
// list, so a scanner that is added here is expected to report, and the report
// says when it does not.
func enrichers(*config.Config) []controller.Enricher {
	return nil
}

func reporter(settings *config.Config, database *store.Store, gitHub *github.Client, owner string, logger *slog.Logger) *report.Scheduler {
	publisher := publisherFor(settings, database, owner, logger)
	publisher.Issues = gitHub
	return &report.Scheduler{Hour: settings.ReportHour(), Publisher: publisher, Logger: logger, Options: reportOptions(settings, database, publisher)}
}

func credentials(settings *config.Config) github.Credentials {
	client := &http.Client{Timeout: gitHubTimeout}
	switch {
	case settings.GitHub.App != nil:
		return &github.App{
			ID: settings.GitHub.App.ID, PrivateKeyFile: settings.GitHub.App.PrivateKeyFile, APIURL: settings.GitHub.APIURL,
			CanComment: settings.Comments.Enabled, ReportRepository: settings.ReportIssueRepository(), HTTPClient: client, Now: time.Now,
		}
	case settings.GitHub.TokenEndpoint != nil:
		return &github.TokenEndpoint{
			URL: settings.GitHub.TokenEndpoint.URL, BearerFile: settings.GitHub.TokenEndpoint.BearerFile, HTTPClient: client, Now: time.Now,
		}
	default:
		return github.TokenFile(settings.GitHub.TokenFile)
	}
}

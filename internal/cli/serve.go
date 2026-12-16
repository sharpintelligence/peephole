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
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/rendering"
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
	if err := rules.ReadyToApprove(); err != nil {
		logger.WarnContext(ctx, "the policy does not name everything that needs a person", "error", err)
	}

	gitHub, err := github.New(github.Options{APIURL: settings.GitHub.APIURL, Credentials: credentials(settings)})
	if err != nil {
		return err
	}
	registry := &metrics.Registry{}
	releases := upstream.New(guardedhttp.NewClient(), gitHub, upstream.PublicEndpoints(), time.Now)
	watcher := controller.New(controller.Options{
		GitHub: gitHub, Store: database, Policy: rules, Verdicts: review.None{},
		Releases: releases, Enrichers: enrichers(settings, gitHub, releases, logger),
		Repositories: settings.Repositories, Interval: settings.Interval(), Comment: settings.Comments.Enabled,
		Owner: rand.Text(), Build: build.Version + " " + build.Commit, Logger: logger, Metrics: registry, Now: time.Now,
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
	err = server.Serve(ctx, listener, server.Handler(database.Ping, registry))
	cancel()
	<-finished
	return err
}

func enrichers(settings *config.Config, gitHub *github.Client, releases *upstream.Resolver, logger *slog.Logger) []controller.Enricher {
	if settings.Rendering == nil {
		return nil
	}
	return []controller.Enricher{rendering.New(rendering.Options{
		Repository: gitHub, Sources: releases, Renderer: render.Client{URL: settings.Rendering.WorkerURL, HTTP: &http.Client{}},
		Rules: settings.Rendering.Repositories, Label: settings.Rendering.NotReversibleLabel, Logger: logger,
	})}
}

func credentials(settings *config.Config) github.Credentials {
	client := &http.Client{Timeout: gitHubTimeout}
	switch {
	case settings.GitHub.App != nil:
		return &github.App{
			ID: settings.GitHub.App.ID, PrivateKeyFile: settings.GitHub.App.PrivateKeyFile, APIURL: settings.GitHub.APIURL,
			CanComment: settings.Comments.Enabled, HTTPClient: client, Now: time.Now,
		}
	case settings.GitHub.TokenEndpoint != nil:
		return &github.TokenEndpoint{
			URL: settings.GitHub.TokenEndpoint.URL, BearerFile: settings.GitHub.TokenEndpoint.BearerFile, HTTPClient: client, Now: time.Now,
		}
	default:
		return github.TokenFile(settings.GitHub.TokenFile)
	}
}

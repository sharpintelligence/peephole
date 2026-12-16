package cli

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/server"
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
	database, err := openDatabase(ctx, settings)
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
	handler := server.Handler(database.Ping, registry)
	desk, verdicts := controller.Reviews(nil), review.Source(review.None{})
	if settings.Reviews.Enabled {
		handler = withRunnerAPI(handler, settings.Reviews, database, gitHub, registry, logger)
		desk, verdicts = newDesk(database, gitHub), database
	}
	watcher := controller.New(controller.Options{
		GitHub: gitHub, Store: database, Policy: rules, Verdicts: verdicts, Reviews: desk,
		Releases:     upstream.New(guardedhttp.NewClient(), gitHub, upstream.PublicEndpoints(), time.Now),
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
	err = server.Serve(ctx, listener, handler)
	cancel()
	<-finished
	return err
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

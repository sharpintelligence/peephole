package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/chartimage"
	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/govulndb"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/rendering"
	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/server"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	gitHubTimeout      = 30 * time.Second
	fixDownloadTimeout = 5 * time.Minute
)

func runServe(ctx context.Context, args []string, stderr io.Writer, build buildinfo.Info) int {
	path, ok := configPath(args)
	if !ok {
		return usageError(stderr, fmt.Sprintf("%s needs %s <file>", serveCommand, configFlag))
	}
	settings, rules, err := config.Load(path)
	if err != nil {
		return failure(stderr, err)
	}
	if err := checkSigning(settings, rules); err != nil {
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
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	database.OnNewerSchema(func(err error) {
		logger.ErrorContext(ctx, "a newer peephole has taken over this database, so this one stops", "error", err)
		stop(err)
	})
	applied, err := database.Migrate(ctx)
	if err != nil {
		return err
	}
	logger.InfoContext(ctx, "database is ready", "applied_migrations", applied)

	gitHub, err := github.New(github.Options{APIURL: settings.GitHub.APIURL, Credentials: credentials(settings)})
	if err != nil {
		return err
	}
	actions := gitHub.Upstream(settings.Repositories[0])
	public := guardedhttp.NewClient()
	modules := gomodule.NewClient(gomodule.Options{
		HTTP: public, Proxy: gomodule.PublicProxy, ChecksumDatabase: gomodule.PublicChecksumDatabase, Keys: gomodule.PublicKeys(), Private: settings.Go.PrivateModules,
		LogHeads: database, Logger: logger,
	})
	registry := &metrics.Registry{}
	owner := rand.Text()
	endpoints := []endpoint{{settings.Listen, withScanAPI(server.Handler(database.Ping, registry), settings, rules, database, registry, logger)}}
	desk, verdicts := controller.Reviews(nil), review.Source(review.None{})
	if settings.Reviews.Enabled {
		endpoints = append(endpoints, endpoint{settings.Reviews.Listen, runnerAPI(settings.Reviews, database, gitHub, registry, logger)})
		verdicts = database
		if desk, err = newDesk(ctx, database, gitHub, forgejo.NewClient(), rules, settings.Repositories[0], logger); err != nil {
			return err
		}
	}
	packages := pypi.NewClient(public)
	releases := upstream.New(public, upstream.DockerHub, time.Now).WithModules(modules).WithPackages(packages).WithActions(actions).WithMovingTags(rules.TagMoves)
	if gitHub.IsGitHubCom() {
		releases = releases.WithReleaseRepositories(actions, rules.ReleaseRepository)
	}
	judge, err := downloadJudge(settings, rules, gitHub, logger)
	if err != nil {
		return err
	}
	if judge != nil {
		releases = releases.WithHostedDownloads(judge)
	}
	fixes, err := fixer(settings, gitHub)
	if err != nil {
		return err
	}
	repairing, err := repairDesk(settings, database, gitHub, owner, registry, logger)
	if err != nil {
		return err
	}
	definitions := &action.Enricher{GitHub: actions}
	watcher := controller.New(controller.Options{
		GitHub: gitHub, Store: database, Polls: database, Policy: rules, Verdicts: verdicts, Reviews: desk, Merging: merging(settings, gitHub, database),
		Fixes: fixes, FixRepositories: settings.FixingRepositories(), Repairs: repairs(settings, database), RepairRepositories: settings.RepairingRepositories(), PinRules: settings.Fixes.Pins,
		Releases: releases, Modules: modules, Inner: definitions,
		Enrichers:    enrichers(settings, database, public, packages, actions, definitions, gitHub, releases, logger),
		Repositories: settings.Repositories, Interval: settings.Interval(), MaxAttempts: *settings.Reviews.MaxAttempts, Comment: settings.Comments.Enabled,
		Owner: owner, Build: build.Version + " " + build.Commit, Logger: logger, Metrics: registry, Now: time.Now,
	})
	if settings.Merges() {
		logger.WarnContext(ctx, "merging is on: peephole asks doorstep to merge what it approves", "doorstep", settings.Merge.URL, "repositories", settings.Merge.Repositories)
		if strings.HasPrefix(strings.ToLower(settings.Merge.URL), "http:") {
			logger.WarnContext(ctx, "the token for doorstep is sent without encryption, because merge.url is http; whoever can read it can have doorstep merge")
		}
	}
	if settings.Fixes.Enabled {
		logger.WarnContext(ctx, "fixes are on: peephole opens pull requests from its own branches", "branch_prefix", settings.Fixes.BranchPrefix, "repositories", settings.Fixes.Repositories)
		if strings.HasPrefix(strings.ToLower(settings.FixAPIURL()), "http:") {
			logger.WarnContext(ctx, "the credential for fixes is sent without encryption, because fixes.api_url is http; whoever can read it can write branches under the prefix")
		}
	}
	var listeners []net.Listener
	var addresses []string
	for _, endpoint := range endpoints {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", endpoint.address)
		if err != nil {
			return err
		}
		defer func() { _ = listener.Close() }()
		listeners, addresses = append(listeners, listener), append(addresses, listener.Addr().String())
	}
	logger.InfoContext(ctx, "watching", "mode", settings.Mode, "listen", addresses[0], "runner_listen", addresses[1:], "repositories", settings.Repositories, "policy", rules.Digest(), "comments", settings.Comments.Enabled)

	var running sync.WaitGroup
	running.Go(func() { watcher.Run(ctx) })
	failures := make([]error, len(endpoints))
	for index, endpoint := range endpoints {
		running.Go(func() {
			defer stop(nil)
			failures[index] = server.Serve(ctx, listeners[index], guard.Handler(logger, endpoint.handler))
		})
	}
	if settings.Report.Enabled {
		running.Go(func() { reporter(settings, database, gitHub, owner, logger).Run(ctx) })
	}
	if settings.Reviews.Jobs != nil {
		running.Go(func() { reviewJobs(settings.Reviews, database, gitHub, owner, registry, logger).Run(ctx) })
	}
	if repairing != nil {
		running.Go(func() { repairing.Run(ctx) })
	}
	running.Wait()
	if cause := context.Cause(ctx); errors.Is(cause, store.ErrNewerSchema) {
		failures = append(failures, cause)
	}
	return errors.Join(failures...)
}

// merging returns nil unless the configuration switches merging on in both places.
func merging(settings *config.Config, gitHub *github.Client, database *store.Store) *controller.Merging {
	if !settings.Merges() {
		return nil
	}
	return &controller.Merging{
		Merger: merger.NewClient(settings.Merge.URL, settings.Merge.TokenFile), Log: database, Commits: gitHub, Repositories: settings.Merge.Repositories,
	}
}

// fixer returns nil unless the configuration switches fixes on. Only its
// branches get the credential that can write.
func fixer(settings *config.Config, gitHub *github.Client) (controller.Fixes, error) {
	if !settings.Fixes.Enabled {
		return nil, nil
	}
	branches, err := ownBranches(settings)
	if err != nil {
		return nil, err
	}
	planned, err := planner(gitHub, settings.Fixes.BranchPrefix, settings.Fixes)
	if err != nil {
		return nil, err
	}
	return &pinfix.Proposer{Planner: planned, Branches: branches, Reader: gitHub, Now: time.Now}, nil
}

func ownBranches(settings *config.Config) (github.Branches, error) {
	writer, err := github.New(github.Options{APIURL: settings.FixAPIURL(), Credentials: fixCredentials(settings)})
	if err != nil {
		return github.Branches{}, err
	}
	return writer.Branches(settings.Fixes.BranchPrefix)
}

func fixCredentials(settings *config.Config) github.Credentials {
	client := &http.Client{Timeout: gitHubTimeout, Transport: privatehttp.NewTransport()}
	fixing := settings.Fixes.GitHub
	switch {
	case fixing.App != nil:
		return &github.App{ID: fixing.App.ID, PrivateKeyFile: fixing.App.PrivateKeyFile, APIURL: settings.GitHub.APIURL, ProposesFixes: true, HTTPClient: client, Now: time.Now}
	case fixing.TokenEndpoint != nil:
		return &github.TokenEndpoint{URL: fixing.TokenEndpoint.URL, BearerFile: fixing.TokenEndpoint.BearerFile, HTTPClient: client, Now: time.Now}
	default:
		return github.TokenFile(fixing.TokenFile)
	}
}

type endpoint struct {
	address string
	handler http.Handler
}

// enrichers lists everything that adds facts about a pull request. Only the
// scans of images and the rendering depend on the configuration.
func enrichers(
	settings *config.Config, database *store.Store, public *http.Client, packages *pypi.Client, actions github.Upstream, definitions *action.Enricher,
	gitHub *github.Client, releases *upstream.Resolver, logger *slog.Logger,
) []controller.Enricher {
	return slices.Concat([]controller.Enricher{
		&govulndb.Enricher{HTTP: public, Database: govulndb.PublicDatabase, States: database, Now: time.Now},
		&pypi.Enricher{Client: packages, Now: time.Now},
		definitions,
		&action.Advisories{Database: actions, Now: time.Now},
		&action.ToolAdvisories{GitHub: actions, Now: time.Now},
		&chartimage.Enricher{Files: gitHub, Charts: &chartimage.Published{Downloads: releases, Now: time.Now}, Logger: logger},
	}, scanEnrichers(settings, gitHub, database, logger), renderingEnrichers(settings, gitHub, releases, logger))
}

func renderingEnrichers(settings *config.Config, gitHub *github.Client, releases *upstream.Resolver, logger *slog.Logger) []controller.Enricher {
	if settings.Rendering == nil {
		return nil
	}
	return []controller.Enricher{rendering.New(rendering.Options{
		Repository: gitHub, Sources: releases, Renderer: render.Client{URL: settings.Rendering.WorkerURL, HTTP: &http.Client{Transport: privatehttp.NewTransport()}},
		Rules: settings.Rendering.Repositories, Label: settings.Rendering.NotReversibleLabel, Logger: logger,
	})}
}

func publisherFor(settings *config.Config, claims report.Claims, owner string, logger *slog.Logger) *report.Publisher {
	publisher := &report.Publisher{Claims: claims, Owner: owner, Logger: logger, IssueRepository: settings.Report.Issue.Repository, IssueInPlace: settings.Report.Issue.InPlace}
	if settings.Report.Webhook.URL != "" {
		publisher.Webhook = &report.Webhook{URL: settings.Report.Webhook.URL, TokenFile: settings.Report.Webhook.TokenFile}
	}
	return publisher
}

func reportOptions(settings *config.Config, database *store.Store, delivery report.Delivery) report.Options {
	return report.Options{
		Source: database, Deployments: report.NoDeployments{}, Delivery: delivery, Repositories: settings.Repositories, Merging: settings.MergingRepositories(),
		PollInterval: settings.Interval(), MaxAttempts: *settings.Reviews.MaxAttempts, ScanConfigured: len(scanEnrichers(settings, nil, nil, nil)) > 0, Now: time.Now,
	}
}

func reporter(settings *config.Config, database *store.Store, gitHub *github.Client, owner string, logger *slog.Logger) *report.Scheduler {
	publisher := publisherFor(settings, database, owner, logger)
	publisher.Issues = gitHub
	return &report.Scheduler{Hour: settings.ReportHour(), Publisher: publisher, Logger: logger, Options: reportOptions(settings, database, publisher)}
}

func credentials(settings *config.Config) github.Credentials {
	client := &http.Client{Timeout: gitHubTimeout, Transport: privatehttp.NewTransport()}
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

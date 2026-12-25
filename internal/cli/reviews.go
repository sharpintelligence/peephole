package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
)

func runnerAPI(settings config.Reviews, database *store.Store, gitHub *github.Client, registry *metrics.Registry, logger *slog.Logger) http.Handler {
	return runnerapi.New(runnerapi.Options{
		Store: database, GitHub: gitHub, Logger: logger, Metrics: registry, Now: time.Now,
		Limits: store.ClaimLimits{
			Lifetime: time.Duration(*settings.ClaimLifetime), MaxAttempts: *settings.MaxAttempts, PerRunner: *settings.ClaimsPerRunner,
		},
		VerdictLifetime: time.Duration(*settings.VerdictLifetime),
	})
}

// newDesk prepares reviews for the policy's release sources and refuses to
// start with one that is not public. When GitHub does not answer, the check is
// left to the moment the source is used.
func newDesk(ctx context.Context, database *store.Store, gitHub *github.Client, rules *policy.Policy, repository string, logger *slog.Logger) (*material.Desk, error) {
	for _, source := range rules.ReleaseSources {
		found, err := gitHub.Repository(ctx, repository, source.Repository)
		switch {
		case err == nil && found.Public:
		case err == nil, errors.Is(err, github.ErrNotFound):
			return nil, fmt.Errorf("%w: release_sources of %s: %s is not a public repository", policy.ErrInvalid, source.Image, source.Repository)
		default:
			logger.WarnContext(ctx, "release source not checked", "image", source.Image, "source", source.Repository, "error", err)
		}
	}
	digest, err := rules.ReleaseSourcesDigest()
	if err != nil {
		return nil, err
	}
	if err := database.VoidOtherSources(ctx, digest); err != nil {
		return nil, err
	}
	return &material.Desk{GitHub: gitHub, Store: database, Policy: rules, Sources: digest, GitHubCom: gitHub.IsGitHubCom()}, nil
}

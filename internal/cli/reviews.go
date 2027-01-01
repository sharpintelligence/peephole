package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/jobs"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/reviewjobs"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
)

// otherGitHub marks the sources of reviews made where the GitHub that is asked
// is not github.com. There the name of an image gives no source, so a review
// made with one is void.
const otherGitHub = "not github.com, "

func runnerAPI(settings config.Reviews, database *store.Store, gitHub *github.Client, registry *metrics.Registry, logger *slog.Logger) http.Handler {
	return runnerapi.New(runnerapi.Options{
		Store: database, GitHub: gitHub, Logger: logger, Metrics: registry, Now: time.Now,
		Limits: store.ClaimLimits{
			Lifetime: time.Duration(*settings.ClaimLifetime), MaxAttempts: *settings.MaxAttempts, PerRunner: *settings.ClaimsPerRunner,
		},
		VerdictLifetime: time.Duration(*settings.VerdictLifetime),
	})
}

func reviewJobs(settings config.Reviews, database *store.Store, gitHub *github.Client, owner string, registry *metrics.Registry, logger *slog.Logger) *reviewjobs.Desk {
	return reviewjobs.New(reviewjobs.Options{
		Store: database, Jobs: jobs.NewClient(settings.Jobs.URL, settings.Jobs.TokenFile), GitHub: gitHub, Agent: settings.Jobs.Agent,
		TimeLimit: time.Duration(*settings.Jobs.TimeLimit), Reviews: *settings.ClaimsPerRunner, MaxAttempts: *settings.MaxAttempts,
		VerdictLifetime: time.Duration(*settings.VerdictLifetime), Owner: owner, Logger: logger, Metrics: registry, Now: time.Now,
	})
}

// newDesk prepares reviews for the policy's release sources and refuses to
// start with one that is not public, or that a Forgejo host redirects to
// another place. One that GitHub has under another name by now only gives a
// warning, because its publisher can rename it at any time. When the host of a source does not answer, the check is left
// to the moment the source is used.
func newDesk(ctx context.Context, database *store.Store, gitHub *github.Client, forge material.Forge, rules *policy.Policy, repository string, logger *slog.Logger) (*material.Desk, error) {
	desk := &material.Desk{GitHub: gitHub, Forge: forge, Store: database, Policy: rules, GitHubCom: gitHub.IsGitHubCom()}
	for _, source := range rules.ReleaseSources {
		found, err := desk.Source(ctx, repository, source)
		switch {
		case err == nil && found.Public && !strings.EqualFold(found.FullName, source.Repository):
			logger.WarnContext(ctx, "release source has another name today, so updates of the image need a person until the policy names it", "image", source.Image, "source", source.Key(), "name", found.FullName)
		case err == nil && found.Public:
		case errors.Is(err, forgejo.ErrRedirected):
			return nil, fmt.Errorf("%w: release_sources of %s: %s answers with a redirect, which is not followed", policy.ErrInvalid, source.Image, source.Key())
		case err == nil, errors.Is(err, github.ErrNotFound):
			return nil, fmt.Errorf("%w: release_sources of %s: %s is not a public repository", policy.ErrInvalid, source.Image, source.Key())
		default:
			logger.WarnContext(ctx, "release source not checked", "image", source.Image, "source", source.Key(), "error", err)
		}
	}
	digest, err := rules.ReleaseSourcesDigest()
	if err != nil {
		return nil, err
	}
	if !desk.GitHubCom {
		digest = otherGitHub + digest
	}
	if err := database.VoidOtherSources(ctx, digest); err != nil {
		return nil, err
	}
	desk.Sources = digest
	return desk, nil
}

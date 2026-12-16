package cli

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

func withRunnerAPI(base http.Handler, settings config.Reviews, database *store.Store, gitHub *github.Client, registry *metrics.Registry, logger *slog.Logger) http.Handler {
	routes := http.NewServeMux()
	routes.Handle("/", base)
	routes.Handle(runnerapi.Prefix, runnerapi.New(runnerapi.Options{
		Store: database, GitHub: gitHub, Logger: logger, Metrics: registry, Now: time.Now,
		Limits: store.ClaimLimits{
			Lifetime: time.Duration(*settings.ClaimLifetime), MaxAttempts: *settings.MaxAttempts, PerRunner: *settings.ClaimsPerRunner,
		},
		VerdictLifetime: time.Duration(*settings.VerdictLifetime),
	}))
	return routes
}

func newDesk(database *store.Store, gitHub *github.Client) *material.Desk {
	registries := upstream.PublicEndpoints()
	return &material.Desk{
		GitHub: gitHub, Store: database, HTTP: guardedhttp.NewClient(),
		Endpoints: material.Endpoints{NPM: registries.NPM, PyPI: registries.PyPI, Crates: registries.Crates},
	}
}

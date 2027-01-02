package cli

import (
	"log/slog"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/jobs"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/repairjobs"
	"github.com/sharpintelligence/peephole/internal/store"
)

// repairs is nil unless coding agents are switched on, so that switching them
// off also ends the approval of what they made.
func repairs(settings *config.Config, database *store.Store) controller.Repairs {
	if len(settings.RepairingRepositories()) == 0 {
		return nil
	}
	return database
}

func repairDesk(settings *config.Config, database *store.Store, gitHub *github.Client, owner string, registry *metrics.Registry, logger *slog.Logger) (*repairjobs.Desk, error) {
	if len(settings.RepairingRepositories()) == 0 {
		return nil, nil
	}
	branches, err := ownBranches(settings)
	if err != nil {
		return nil, err
	}
	agents, service := settings.Fixes.Agents, settings.Reviews.Jobs
	return repairjobs.New(repairjobs.Options{
		Store: database, Jobs: jobs.NewClient(service.URL, service.TokenFile), Reader: gitHub, Branches: branches, Prefix: settings.Fixes.BranchPrefix,
		Repositories: agents.Repositories, Agent: agents.Agent, TimeLimit: time.Duration(*agents.TimeLimit), AtOnce: *agents.AtOnce, Owner: owner, Logger: logger, Metrics: registry,
	}), nil
}

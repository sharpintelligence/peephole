package report

import (
	"context"
	"errors"
	"time"
)

// ErrDeploymentsUnavailable means nothing records deployments yet. The report
// then says so instead of showing an empty list that would look like a quiet week.
var ErrDeploymentsUnavailable = errors.New("deployment history is not available")

// DeploymentResult is how a deployment ended.
type DeploymentResult string

// Results of a deployment.
const (
	Merged     DeploymentResult = "merged"
	Failed     DeploymentResult = "failed"
	RolledBack DeploymentResult = "rolled back"
)

// Deployment is one merge the merger carried out and what became of it.
// EvidenceURL points at the merger's own record of it.
type Deployment struct {
	Repository  string
	Number      int
	Title       string
	URL         string
	Result      DeploymentResult
	At          time.Time
	EvidenceURL string
}

// DeploymentHistory is what the merger offers the report: its deployments
// from the first moment up to, not including, the second.
type DeploymentHistory interface {
	Deployments(ctx context.Context, from, to time.Time) ([]Deployment, error)
}

// NoDeployments is the history to use while no merger exists.
type NoDeployments struct{}

// Deployments implements DeploymentHistory.
func (NoDeployments) Deployments(context.Context, time.Time, time.Time) ([]Deployment, error) {
	return nil, ErrDeploymentsUnavailable
}

// DeploymentsState says whether the report knows what was deployed.
type DeploymentsState string

// States of the deployment section.
const (
	DeploymentsKnown       DeploymentsState = "known"
	DeploymentsUnavailable DeploymentsState = "unavailable"
	DeploymentsFailed      DeploymentsState = "failed"
)

// Deployments is the deployment section of a report.
type Deployments struct {
	State DeploymentsState
	Items []Deployment
	Error string
}

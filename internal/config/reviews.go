package config

import (
	"cmp"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/privatehttp"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

const (
	defaultReviewListen    = ":8081"
	defaultClaimLifetime   = 45 * time.Minute
	minimumClaimLifetime   = 5 * time.Minute
	maximumClaimLifetime   = 4 * time.Hour
	defaultVerdictLifetime = 14 * 24 * time.Hour
	minimumVerdictLifetime = time.Hour
	maximumVerdictLifetime = 60 * 24 * time.Hour
	defaultMaxAttempts     = 3
	maximumMaxAttempts     = 20
	defaultClaimsPerRunner = 4
	maximumClaimsPerRunner = 100
	defaultJobAgent        = "pi"
	defaultJobTimeLimit    = 20 * time.Minute
	minimumJobTimeLimit    = time.Minute
	maximumJobTimeLimit    = 2 * time.Hour
)

// Reviews controls the interface through which runners review updates. It has
// its own address, because metrics name the watched repositories to anyone.
type Reviews struct {
	Enabled         bool                 `yaml:"enabled"`
	Listen          string               `yaml:"listen"`
	ClaimLifetime   *strictyaml.Duration `yaml:"claim_lifetime"`
	VerdictLifetime *strictyaml.Duration `yaml:"verdict_lifetime"`
	MaxAttempts     *int                 `yaml:"max_attempts"`
	ClaimsPerRunner *int                 `yaml:"claims_per_runner"`
	Jobs            *ReviewJobs          `yaml:"jobs"`
}

// ReviewJobs names a job service whose agents answer the questions of each
// review, so that no runner is needed.
type ReviewJobs struct {
	URL       string               `yaml:"url"`
	TokenFile string               `yaml:"token_file"`
	Agent     string               `yaml:"agent"`
	TimeLimit *strictyaml.Duration `yaml:"time_limit"`
}

func (r *Reviews) applyDefaults() {
	if r.Listen == "" {
		r.Listen = defaultReviewListen
	}
	fillIn(&r.ClaimLifetime, strictyaml.Duration(defaultClaimLifetime))
	fillIn(&r.VerdictLifetime, strictyaml.Duration(defaultVerdictLifetime))
	fillIn(&r.MaxAttempts, defaultMaxAttempts)
	fillIn(&r.ClaimsPerRunner, defaultClaimsPerRunner)
	if r.Jobs != nil {
		r.Jobs.Agent = cmp.Or(r.Jobs.Agent, defaultJobAgent)
		fillIn(&r.Jobs.TimeLimit, strictyaml.Duration(defaultJobTimeLimit))
	}
}

func fillIn[Value any](field **Value, value Value) {
	if *field == nil {
		*field = &value
	}
}

func (r *Reviews) problems() []string {
	var found []string
	between := func(field string, value, minimum, maximum time.Duration) {
		if value < minimum || value > maximum {
			found = append(found, fmt.Sprintf("reviews.%s must be between %s and %s", field, minimum, maximum))
		}
	}
	upTo := func(field string, value, maximum int) {
		if value < 1 || value > maximum {
			found = append(found, fmt.Sprintf("reviews.%s must be between 1 and %d", field, maximum))
		}
	}
	between("claim_lifetime", time.Duration(*r.ClaimLifetime), minimumClaimLifetime, maximumClaimLifetime)
	between("verdict_lifetime", time.Duration(*r.VerdictLifetime), minimumVerdictLifetime, maximumVerdictLifetime)
	upTo("max_attempts", *r.MaxAttempts, maximumMaxAttempts)
	upTo("claims_per_runner", *r.ClaimsPerRunner, maximumClaimsPerRunner)
	if r.Jobs == nil {
		return found
	}
	between("jobs.time_limit", time.Duration(*r.Jobs.TimeLimit), minimumJobTimeLimit, maximumJobTimeLimit)
	if !r.Enabled {
		found = append(found, "reviews.jobs needs reviews.enabled")
	}
	if r.Jobs.TokenFile == "" {
		found = append(found, "reviews.jobs needs token_file")
	}
	if parsed, err := url.Parse(r.Jobs.URL); !validURL(r.Jobs.URL) || strings.ContainsAny(r.Jobs.URL, "?#") || err == nil && parsed.Scheme == "http" && !privatehttp.ClusterService(parsed.Hostname()) {
		found = append(found, "reviews.jobs.url must be an https URL, or http to a cluster Service (<service>.<namespace>.svc.cluster.local), without a query")
	}
	return found
}

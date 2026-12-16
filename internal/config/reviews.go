package config

import (
	"fmt"
	"time"

	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

const (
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
)

// Reviews controls the interface through which runners review updates.
type Reviews struct {
	Enabled         bool                 `yaml:"enabled"`
	ClaimLifetime   *strictyaml.Duration `yaml:"claim_lifetime"`
	VerdictLifetime *strictyaml.Duration `yaml:"verdict_lifetime"`
	MaxAttempts     *int                 `yaml:"max_attempts"`
	ClaimsPerRunner *int                 `yaml:"claims_per_runner"`
}

func (r *Reviews) applyDefaults() {
	fillIn(&r.ClaimLifetime, strictyaml.Duration(defaultClaimLifetime))
	fillIn(&r.VerdictLifetime, strictyaml.Duration(defaultVerdictLifetime))
	fillIn(&r.MaxAttempts, defaultMaxAttempts)
	fillIn(&r.ClaimsPerRunner, defaultClaimsPerRunner)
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
	return found
}

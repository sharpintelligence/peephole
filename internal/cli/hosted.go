package cli

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// approvalHosts are the hosts that dockerfile_args of the policy lists, with
// what fixes.hosts says about each. An approval rests on both files and on the
// keys of the project, so the two must agree, and neither may lack an entry.
func approvalHosts(fixes config.Fixes, rules *policy.Policy) (map[string]pinfix.Host, error) {
	keys := map[string]bool{}
	for repository := range fixes.Keys {
		keys[strings.ToLower(repository)] = true
	}
	hosts := map[string]pinfix.Host{}
	for _, argument := range rules.ArgumentsOfDockerfiles() {
		for _, name := range argument.Hosts {
			host, listed := fixes.Hosts[name]
			switch {
			case !listed:
				return nil, fmt.Errorf("dockerfile_args of %s: the host %s is not listed in fixes.hosts of the configuration", argument.Arg, name)
			case !strings.EqualFold(host.Repository, argument.Repository):
				return nil, fmt.Errorf("dockerfile_args of %s: the host %s is listed for %s, and in fixes.hosts of the configuration for %s", argument.Arg, name, argument.Repository, host.Repository)
			case host.Tag != argument.ReleaseTag:
				return nil, fmt.Errorf("dockerfile_args of %s: releases have the tag %s, and in fixes.hosts of the configuration %s has the tag %s", argument.Arg, argument.ReleaseTag, name, host.Tag)
			case !keys[strings.ToLower(host.Repository)]:
				return nil, fmt.Errorf("dockerfile_args of %s: the host %s needs the keys of %s in fixes.keys of the configuration", argument.Arg, name, host.Repository)
			}
			hosts[name] = host
		}
	}
	return hosts, nil
}

// checkSigning refuses a configuration whose hosts or keys cannot be used. The
// key files are read if a fix or an approval can rest on them.
func checkSigning(settings *config.Config, rules *policy.Policy) error {
	hosts, err := approvalHosts(settings.Fixes, rules)
	if err != nil || !settings.Fixes.Enabled && len(hosts) == 0 {
		return err
	}
	_, err = keyrings(settings.Fixes.Keys)
	return err
}

// downloadJudge returns nil if the policy lists no host. It works whether or
// not fixes are switched on, and knows only the hosts that the policy lists.
func downloadJudge(settings *config.Config, rules *policy.Policy, gitHub *github.Client, logger *slog.Logger) (*pinfix.Judge, error) {
	hosts, err := approvalHosts(settings.Fixes, rules)
	if err != nil || len(hosts) == 0 {
		return nil, err
	}
	planned, err := planner(gitHub, settings.Fixes.BranchPrefix, config.Fixes{Hosts: hosts, Keys: settings.Fixes.Keys})
	if err != nil {
		return nil, err
	}
	return &pinfix.Judge{Resolver: planned.Resolver, CredentialRepository: settings.Repositories[0], Logger: logger}, nil
}

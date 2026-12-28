package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guardedhttp"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/privatehttp"
)

const (
	previewFixCommand = "preview-fix"
	previewFixNeeds   = previewFixCommand + " needs --repository <owner/name> --number <n>, and optionally --commit <sha>, --config <file>, --branch-prefix <prefix>, --token-file <file> and --api-url <address>"
)

func runPreviewFix(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var repository, commit, configFile, prefix, tokenFile, address string
	var number int
	flags := newFlags(previewFixCommand)
	flags.StringVar(&repository, "repository", "", "")
	flags.IntVar(&number, "number", 0, "")
	flags.StringVar(&commit, "commit", "", "")
	flags.StringVar(&configFile, "config", "", "")
	flags.StringVar(&prefix, "branch-prefix", config.DefaultBranchPrefix, "")
	flags.StringVar(&tokenFile, "token-file", "", "")
	flags.StringVar(&address, "api-url", publicGitHub, "")
	if err := flags.Parse(args); err != nil {
		return usageError(stderr, fmt.Sprintf("%s: %v", previewFixCommand, err))
	}
	if flags.NArg() > 0 || !github.ValidRepository(repository) || number < 1 || !github.ValidBranchPrefix(prefix) {
		return usageError(stderr, previewFixNeeds)
	}
	fixes, err := configuredFixes(configFile)
	if err != nil {
		return failure(stderr, err)
	}
	credentials, err := readerCredentials(tokenFile)
	if err != nil {
		return failure(stderr, err)
	}
	client, err := github.New(github.Options{APIURL: address, Credentials: credentials, HTTPClient: &http.Client{Timeout: gitHubTimeout, Transport: privatehttp.NewTransport()}})
	if err != nil {
		return failure(stderr, err)
	}
	pull, err := client.PullRequest(ctx, repository, number)
	if err != nil {
		return failure(stderr, err)
	}
	head := pull.HeadSHA
	if commit != "" {
		head = commit
	}
	planned, err := planner(client, prefix, fixes)
	if err != nil {
		return failure(stderr, err)
	}
	proposal, result, err := planned.Plan(ctx, pinfix.Pull{
		Repository: repository, Number: pull.Number, URL: pull.URL, Title: pull.Title, HeadSHA: head, HeadBranch: pull.HeadBranch, BaseSHA: pull.BaseSHA, BaseBranch: pull.BaseBranch,
	})
	if err != nil {
		return failure(stderr, err)
	}
	switch result {
	case pinfix.Fixable:
		return write(stdout, stderr, proposal.Preview())
	case pinfix.NotFixable:
		return write(stdout, stderr, fmt.Sprintf("%s#%d changes a file in a way that gets no fix at %s, and a checksum may be left behind\n", repository, number, head))
	case pinfix.NoneLeftBehind:
	}
	return write(stdout, stderr, fmt.Sprintf("%s#%d leaves no checksum behind at %s\n", repository, number, head))
}

func configuredFixes(configFile string) (config.Fixes, error) {
	if configFile == "" {
		return config.Fixes{}, nil
	}
	data, err := os.ReadFile(filepath.Clean(configFile))
	if err != nil {
		return config.Fixes{}, err
	}
	settings, err := config.Parse(data)
	if err != nil {
		return config.Fixes{}, fmt.Errorf("%s: %w", configFile, err)
	}
	return settings.Fixes, nil
}

func planner(gitHub *github.Client, prefix string, fixes config.Fixes) (pinfix.Planner, error) {
	keys, err := keyrings(fixes.Keys)
	if err != nil {
		return pinfix.Planner{}, err
	}
	downloads := guardedhttp.NewClient()
	downloads.Timeout = fixDownloadTimeout
	return pinfix.Planner{
		Files: gitHub, Prefix: prefix, Rules: fixes.Pins,
		Resolver: pinfix.Resolver{
			Hosts: fixes.Hosts, Keys: keys, Now: time.Now, Releases: gitHub, Downloads: pinfix.HTTPDownloads{Client: downloads},
			Signatures: pinfix.Sigstore{Trust: pinfix.PublicTrust(time.Now)}, OpenPGP: pinfix.OpenPGP{Now: time.Now},
		},
	}, nil
}

// keyrings reads the key file of every project in fixes.keys, once. A file
// that cannot be read, or that lacks a listed key, is an error.
func keyrings(configured map[string]pinfix.SigningKeys) (map[string]pinfix.Keyring, error) {
	keys := map[string]pinfix.Keyring{}
	for _, repository := range slices.Sorted(maps.Keys(configured)) {
		signing := configured[repository]
		armored, err := os.ReadFile(filepath.Clean(signing.File))
		if err != nil {
			return nil, fmt.Errorf("fixes.keys: %s: %w", repository, err)
		}
		if keys[strings.ToLower(repository)], err = pinfix.LoadKeyring(armored, signing.Fingerprints); err != nil {
			return nil, fmt.Errorf("fixes.keys: %s: %s: %w", repository, signing.File, err)
		}
	}
	return keys, nil
}

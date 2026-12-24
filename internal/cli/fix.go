package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/sharpintelligence/peephole/internal/config"
	"github.com/sharpintelligence/peephole/internal/github"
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
	proposal, needed, err := planner(client, prefix, fixes).Plan(ctx, pinfix.Pull{
		Repository: repository, Number: pull.Number, URL: pull.URL, Title: pull.Title, HeadSHA: head, HeadBranch: pull.HeadBranch, BaseSHA: pull.BaseSHA, BaseBranch: pull.BaseBranch,
	})
	if err != nil {
		return failure(stderr, err)
	}
	if !needed {
		return write(stdout, stderr, fmt.Sprintf("%s#%d leaves no checksum behind at %s\n", repository, number, head))
	}
	return write(stdout, stderr, proposal.Preview())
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

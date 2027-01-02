package github

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	blobType    = "blob"
	stateAll    = "all"
	stateClosed = "closed"
	paragraph   = "\n\n"
)

// MaxDescription is how many bytes GitHub takes as the description of a pull request.
const MaxDescription = 65536

var (
	// ErrNotOwnBranch means that a write was asked for on a branch that does not start with the prefix.
	ErrNotOwnBranch = errors.New("not one of peephole's own branches")

	// ErrNotOwnPull means that a write was asked for on a pull request that does not come from the branch named with it.
	ErrNotOwnPull = errors.New("not a pull request from that branch")

	branchName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
)

// ValidBranchPrefix reports whether prefix can begin branch names: segments
// of letters, digits, dots, dashes and underscores, each followed by a slash.
func ValidBranchPrefix(prefix string) bool {
	trimmed, found := strings.CutSuffix(prefix, "/")
	return found && branchName.MatchString(trimmed) && !strings.Contains(prefix, "..") && !strings.HasSuffix(trimmed, ".lock")
}

// Branches writes peephole's own branches and opens pull requests from them.
// Every call refuses a branch that does not start with its prefix, so it can
// never write to a branch of the update bot or of anybody else. The one pull
// request it changes must come from such a branch, by GitHub's own list. It
// has no call that merges, approves or reopens.
type Branches struct {
	client *Client
	prefix string
}

// Branches returns a writer for the branches that start with prefix. The
// client's credentials need write access to contents and pull requests.
func (c *Client) Branches(prefix string) (Branches, error) {
	if !ValidBranchPrefix(prefix) {
		return Branches{}, fmt.Errorf("invalid branch prefix %q", prefix)
	}
	return Branches{client: c, prefix: prefix}, nil
}

// BranchHead is the commit a branch points to and that commit's parents.
type BranchHead struct {
	SHA     string
	Parents []string
}

// ProposedPull is a pull request from one of peephole's own branches.
type ProposedPull struct {
	Number      int
	URL         string
	Title       string
	Description string
	Open        bool
	Merged      bool
}

// NewFile is the content of a file in a new commit.
type NewFile struct {
	Path    string
	Mode    string
	Content []byte
}

func (b Branches) own(branch string) error {
	rest, found := strings.CutPrefix(branch, b.prefix)
	if !found || !branchName.MatchString(rest) || strings.Contains(rest, "..") {
		return fmt.Errorf("%w: %q", ErrNotOwnBranch, branch)
	}
	return nil
}

func (b Branches) refAddress(repository, kind, branch string) string {
	return b.client.endpoint(nil, repositoryEndpoint(repository, append([]string{"git", kind, "heads"}, strings.Split(branch, "/")...)...)...)
}

// Head returns the commit of a branch, and false if the branch does not exist.
func (b Branches) Head(ctx context.Context, repository, branch string) (BranchHead, bool, error) {
	if err := b.own(branch); err != nil {
		return BranchHead{}, false, err
	}
	var ref struct {
		Ref    string `json:"ref"`
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	_, err := b.client.get(ctx, repository, b.refAddress(repository, "ref", branch), &ref)
	if errors.Is(err, ErrNotFound) {
		return BranchHead{}, false, nil
	}
	if err != nil {
		return BranchHead{}, false, fmt.Errorf("read branch: %w", err)
	}
	if ref.Ref != branchReference+branch || ref.Object.SHA == "" {
		return BranchHead{}, false, fmt.Errorf("read branch: %w: GitHub answered with %q", ErrIncomplete, ref.Ref)
	}
	commit, err := b.gitCommit(ctx, repository, ref.Object.SHA)
	if err != nil {
		return BranchHead{}, false, err
	}
	head := BranchHead{SHA: ref.Object.SHA}
	for _, parent := range commit.Parents {
		head.Parents = append(head.Parents, parent.SHA)
	}
	return head, true, nil
}

type gitCommitResponse struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
}

func (b Branches) gitCommit(ctx context.Context, repository, sha string) (gitCommitResponse, error) {
	var commit gitCommitResponse
	if _, err := b.client.get(ctx, repository, b.client.endpoint(nil, repositoryEndpoint(repository, "git", "commits", sha)...), &commit); err != nil {
		return gitCommitResponse{}, fmt.Errorf("read commit: %w", err)
	}
	if commit.Tree.SHA == "" {
		return gitCommitResponse{}, fmt.Errorf("read commit: %w: no tree", ErrIncomplete)
	}
	return commit, nil
}

// Push makes one commit on top of parent that changes files, and points the
// branch at it. With replace an existing branch is moved, otherwise it is
// created. It returns the new commit.
func (b Branches) Push(ctx context.Context, repository, branch, parent string, files []NewFile, message string, replace bool) (string, error) {
	if err := b.own(branch); err != nil {
		return "", err
	}
	base, err := b.gitCommit(ctx, repository, parent)
	if err != nil {
		return "", err
	}
	type treeEntry struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	var entries []treeEntry
	for _, file := range files {
		var blob struct {
			SHA string `json:"sha"`
		}
		payload := map[string]string{"content": base64.StdEncoding.EncodeToString(file.Content), "encoding": base64Encoding}
		if err := b.post(ctx, repository, &blob, payload, "git", "blobs"); err != nil {
			return "", fmt.Errorf("write file: %w", err)
		}
		entries = append(entries, treeEntry{Path: file.Path, Mode: file.Mode, Type: blobType, SHA: blob.SHA})
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if err := b.post(ctx, repository, &tree, map[string]any{"base_tree": base.Tree.SHA, "tree": entries}, "git", "trees"); err != nil {
		return "", fmt.Errorf("write tree: %w", err)
	}
	made, err := b.commit(ctx, repository, parent, tree.SHA, message)
	if err != nil {
		return "", err
	}
	if err := b.Point(ctx, repository, branch, made, replace); err != nil {
		return "", err
	}
	return made, nil
}

// Squash makes one commit on top of parent with the files that the commit
// source has. Neither source nor anything between the two is part of it, so
// all of it is peephole's own work, which GitHub signs. No branch has it until
// Point is called.
func (b Branches) Squash(ctx context.Context, repository, parent, source, message string) (string, error) {
	finished, err := b.gitCommit(ctx, repository, source)
	if err != nil {
		return "", err
	}
	return b.commit(ctx, repository, parent, finished.Tree.SHA, message)
}

// Point makes a branch end at a commit. With replace an existing branch is
// moved, otherwise it is created.
func (b Branches) Point(ctx context.Context, repository, branch, commit string, replace bool) error {
	if err := b.own(branch); err != nil {
		return err
	}
	var moved struct {
		Ref string `json:"ref"`
	}
	var err error
	if replace {
		err = b.client.write(ctx, repository, http.MethodPatch, b.refAddress(repository, "refs", branch), map[string]any{"sha": commit, "force": true}, &moved)
	} else {
		err = b.post(ctx, repository, &moved, map[string]string{"ref": branchReference + branch, "sha": commit}, "git", "refs")
	}
	if err != nil {
		return fmt.Errorf("write branch: %w", err)
	}
	return nil
}

func (b Branches) commit(ctx context.Context, repository, parent, tree, message string) (string, error) {
	var commit struct {
		SHA string `json:"sha"`
	}
	if err := b.post(ctx, repository, &commit, map[string]any{"message": message, "tree": tree, "parents": []string{parent}}, "git", "commits"); err != nil {
		return "", fmt.Errorf("write commit: %w", err)
	}
	return commit.SHA, nil
}

func (b Branches) post(ctx context.Context, repository string, out, payload any, segments ...string) error {
	return b.client.write(ctx, repository, http.MethodPost, b.client.endpoint(nil, repositoryEndpoint(repository, segments...)...), payload, out)
}

// Pulls lists the pull requests from a branch of the repository itself, in every state.
func (b Branches) Pulls(ctx context.Context, repository, branch string) ([]ProposedPull, error) {
	if err := b.own(branch); err != nil {
		return nil, err
	}
	owner, _, _ := strings.Cut(repository, "/")
	var found []ProposedPull
	address := b.client.endpoint(paged(url.Values{"head": {owner + ":" + branch}, "state": {stateAll}}), repositoryEndpoint(repository, "pulls")...)
	err := eachPage(ctx, b.client, repository, address, func(page []pullResponse) bool {
		for _, pull := range page {
			if pull.Head.Ref == branch && strings.EqualFold(pull.Head.Repo.FullName, repository) {
				found = append(found, ProposedPull{Number: pull.Number, URL: pull.URL, Title: pull.Title, Description: pull.Body, Open: pull.State == stateOpen, Merged: pull.MergedAt != nil})
			}
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list pull requests: %w", err)
	}
	return found, nil
}

// Open opens a pull request from branch into base.
func (b Branches) Open(ctx context.Context, repository, branch, base, title, body string) (ProposedPull, error) {
	if err := b.own(branch); err != nil {
		return ProposedPull{}, err
	}
	var opened pullResponse
	payload := map[string]any{"title": title, "head": branch, "base": base, "body": body, "maintainer_can_modify": false}
	if err := b.post(ctx, repository, &opened, payload, "pulls"); err != nil {
		return ProposedPull{}, fmt.Errorf("open pull request: %w", err)
	}
	if opened.Number == 0 {
		return ProposedPull{}, fmt.Errorf("open pull request: %w: no number", ErrIncomplete)
	}
	return ProposedPull{Number: opened.Number, URL: opened.URL, Open: true}, nil
}

// Retire puts mark and under it reason at the top of the description of an
// open pull request from branch, and closes it if closed. It reports false
// and writes nothing if the pull request is no longer open or its description
// already starts with mark, so the same notice is never written twice. A
// number that GitHub does not list for the branch is refused. A description
// that grows beyond MaxDescription loses its end.
func (b Branches) Retire(ctx context.Context, repository, branch string, number int, mark, reason string, closed bool) (bool, error) {
	pull, unmarked, err := b.unmarked(ctx, repository, branch, number, mark)
	if err != nil || !unmarked {
		return false, err
	}
	payload := map[string]string{"body": cut(mark+paragraph+reason+paragraph+pull.Description, MaxDescription)}
	if closed {
		payload["state"] = stateClosed
	}
	retired, err := b.change(ctx, repository, number, payload)
	if err != nil {
		return false, err
	}
	if closed && retired.State != stateClosed {
		return false, fmt.Errorf("change pull request: %w: GitHub answered with %d, %s", ErrIncomplete, retired.Number, retired.State)
	}
	return true, nil
}

// Describe replaces the title and the description of an open pull request
// from branch. Like Retire it refuses a number that GitHub does not list for
// the branch, and reports false and writes nothing if the pull request is no
// longer open or its description starts with mark. A body beyond
// MaxDescription loses its end.
func (b Branches) Describe(ctx context.Context, repository, branch string, number int, mark, title, body string) (bool, error) {
	if _, unmarked, err := b.unmarked(ctx, repository, branch, number, mark); err != nil || !unmarked {
		return false, err
	}
	if _, err := b.change(ctx, repository, number, map[string]string{"title": title, "body": cut(body, MaxDescription)}); err != nil {
		return false, err
	}
	return true, nil
}

// unmarked reads a pull request from branch, and reports whether it is open
// and its description does not start with mark.
func (b Branches) unmarked(ctx context.Context, repository, branch string, number int, mark string) (ProposedPull, bool, error) {
	pulls, err := b.Pulls(ctx, repository, branch)
	if err != nil {
		return ProposedPull{}, false, err
	}
	index := slices.IndexFunc(pulls, func(pull ProposedPull) bool { return pull.Number == number })
	if index < 0 {
		return ProposedPull{}, false, fmt.Errorf("%w: %d from %q", ErrNotOwnPull, number, branch)
	}
	pull := pulls[index]
	return pull, pull.Open && !strings.HasPrefix(pull.Description, mark), nil
}

func (b Branches) change(ctx context.Context, repository string, number int, payload map[string]string) (pullResponse, error) {
	var changed pullResponse
	address := b.client.endpoint(nil, repositoryEndpoint(repository, "pulls", strconv.Itoa(number))...)
	if err := b.client.write(ctx, repository, http.MethodPatch, address, payload, &changed); err != nil {
		return pullResponse{}, fmt.Errorf("change pull request: %w", err)
	}
	if changed.Number != number {
		return pullResponse{}, fmt.Errorf("change pull request: %w: GitHub answered with %d, %s", ErrIncomplete, changed.Number, changed.State)
	}
	return changed, nil
}

func cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

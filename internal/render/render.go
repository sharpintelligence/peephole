// Package render is the contract between the controller and the render worker,
// which runs helm and kustomize on content nobody vouches for. A request holds
// everything the worker needs, so the worker has no credential and no use for
// a network.
package render

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// Limits of the contract.
const (
	MaxRequestBytes  = 96 << 20
	MaxResponseBytes = 1 << 20
	MaxDiffBytes     = 32 << 10
	MaxReasons       = 100
	MaxDetailBytes   = 400
	MaxFiles         = 2000
)

// Path is where the worker answers requests.
const Path = "/v1/render"

const jsonType = "application/json"

// Kind says which tool renders a source.
type Kind string

// Kinds of source.
const (
	Chart         Kind = "chart"
	Kustomization Kind = "kustomization"
)

// Unit is one chart or kustomization and how it is installed. Directory and
// Values are relative to the root of the repository.
type Unit struct {
	Kind        Kind     `json:"kind"`
	Directory   string   `json:"directory"`
	Release     string   `json:"release,omitempty"`
	Namespace   string   `json:"namespace,omitempty"`
	Values      []string `json:"values,omitempty"`
	SkipCRDs    bool     `json:"skip_crds,omitempty"`
	KubeVersion string   `json:"kube_version,omitempty"`
	APIVersions []string `json:"api_versions,omitempty"`
}

// File is one file of the repository, or a downloaded chart put where helm expects it.
type File struct {
	Path    string `json:"path"`
	Content []byte `json:"content"`
}

// Remote is the archive behind a remote entry of a kustomization.
type Remote struct {
	Entry   string `json:"entry"`
	Archive []byte `json:"archive"`
}

// Source is everything that takes part in one rendering.
type Source struct {
	Files   []File   `json:"files"`
	Remotes []Remote `json:"remotes,omitempty"`
}

// Request asks for a comparison of two versions of a unit.
type Request struct {
	Unit   Unit   `json:"unit"`
	Before Source `json:"before"`
	After  Source `json:"after"`
}

// Response is the result. Request repeats the digest of the request it
// answers. Visible counts the resources with a difference that means
// something. Complete says that everything the update can change was rendered
// and judged. Unused lists changed files that do not take part in the
// rendering. All fields have to be present.
type Response struct {
	Request       string                 `json:"request"`
	Reasons       []facts.RollbackReason `json:"reasons"`
	Added         int                    `json:"added"`
	Changed       int                    `json:"changed"`
	Removed       int                    `json:"removed"`
	Visible       int                    `json:"visible"`
	Complete      bool                   `json:"complete"`
	LeftOut       []string               `json:"left_out"`
	Unused        []string               `json:"unused"`
	Diff          string                 `json:"diff"`
	DiffTruncated bool                   `json:"diff_truncated"`
	Tool          string                 `json:"tool"`
}

// Digest identifies an encoded request.
func Digest(request []byte) string {
	sum := sha256.Sum256(request)
	return hex.EncodeToString(sum[:])
}

// ErrMalformed means the worker's answer does not follow the contract.
var ErrMalformed = errors.New("malformed answer from the render worker")

var reasonCode = regexp.MustCompile(`^[a-z][a-z-]{0,39}$`)

// Client sends requests to a worker.
type Client struct {
	URL  string
	HTTP *http.Client
}

// Render asks the worker to compare both versions.
func (c Client) Render(ctx context.Context, request Request) (Response, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return Response{}, err
	}
	if len(body) > MaxRequestBytes {
		return Response{Reasons: []facts.RollbackReason{{Code: facts.RenderTooLarge, Detail: "the files needed to render it are too large"}}}, nil
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.URL, "/")+Path, bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	post.Header.Set("Content-Type", jsonType)
	answer, err := c.HTTP.Do(post)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = answer.Body.Close() }()
	if answer.StatusCode != http.StatusOK {
		return Response{}, fmt.Errorf("the render worker answered %d", answer.StatusCode)
	}
	received, err := io.ReadAll(io.LimitReader(answer.Body, MaxResponseBytes+1))
	if err != nil {
		return Response{}, err
	}
	return parseResponse(received, Digest(body))
}

func parseResponse(body []byte, question string) (Response, error) {
	if len(body) > MaxResponseBytes {
		return Response{}, fmt.Errorf("%w: too large", ErrMalformed)
	}
	var present map[string]json.RawMessage
	if err := json.Unmarshal(body, &present); err != nil {
		return Response{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	expected := reflect.TypeFor[Response]()
	for index := range expected.NumField() {
		if content, found := present[expected.Field(index).Tag.Get("json")]; !found || string(content) == "null" {
			return Response{}, fmt.Errorf("%w: %s is missing", ErrMalformed, expected.Field(index).Name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var response Response
	if err := decoder.Decode(&response); err != nil {
		return Response{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	negative := min(response.Added, response.Changed, response.Removed, response.Visible) < 0
	unnamed := slices.ContainsFunc(response.Reasons, func(reason facts.RollbackReason) bool { return !reasonCode.MatchString(string(reason.Code)) })
	if response.Request != question || negative || unnamed || len(response.Reasons) > MaxReasons+1 || len(response.Diff) > MaxDiffBytes {
		return Response{}, ErrMalformed
	}
	return response, nil
}

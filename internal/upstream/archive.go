package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	ociScheme       = "oci://"
	digestAlgorithm = "sha256:"
	chartLayer      = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	chartManifest   = "application/vnd.oci.image.manifest.v1+json"
	indexFile       = "index.yaml"
	gitHubArchives  = "https://codeload.github.com"
)

// Chart downloads one version of a Helm chart and checks it against the hash
// the repository lists, if it lists one.
func (r *Resolver) Chart(ctx context.Context, repository, name, chartVersion string) ([]byte, error) {
	var content []byte
	var expected string
	var err error
	if registry, isOCI := strings.CutPrefix(repository, ociScheme); isOCI {
		content, expected, err = r.registryChart(ctx, parseImageName(registry+"/"+name), chartVersion)
	} else {
		content, expected, err = r.repositoryChart(ctx, strings.TrimSuffix(repository, "/"), name, chartVersion)
	}
	if err != nil {
		return nil, fmt.Errorf("download chart %s %s: %w", name, chartVersion, err)
	}
	sum := sha256.Sum256(content)
	if expected = strings.TrimPrefix(expected, digestAlgorithm); expected != "" && expected != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("download chart %s %s: the content does not match its hash", name, chartVersion)
	}
	return content, nil
}

func (r *Resolver) repositoryChart(ctx context.Context, repository, name, chartVersion string) (content []byte, expected string, err error) {
	base, err := url.Parse(repository + "/" + indexFile)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errUnsupported, err)
	}
	_, body, err := r.fetch(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return nil, "", err
	}
	var index struct {
		Entries map[string][]struct {
			Version string   `yaml:"version"`
			Digest  string   `yaml:"digest"`
			URLs    []string `yaml:"urls"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(body, &index); err != nil {
		return nil, "", fmt.Errorf("malformed chart index: %w", err)
	}
	for _, published := range index.Entries[name] {
		if published.Version != chartVersion || len(published.URLs) == 0 {
			continue
		}
		location, err := base.Parse(published.URLs[0])
		if err != nil {
			return nil, "", fmt.Errorf("malformed chart index: %w", err)
		}
		_, content, err := r.fetch(ctx, http.MethodGet, location.String(), nil)
		return content, published.Digest, err
	}
	return nil, "", errMissing
}

func (r *Resolver) registryChart(ctx context.Context, chart imageName, chartVersion string) (content []byte, expected string, err error) {
	base := secureScheme + chart.host() + "/v2/" + chart.repository
	header := http.Header{"Accept": {chartManifest}}
	tag := strings.ReplaceAll(chartVersion, "+", "_")
	address := base + "/manifests/" + url.PathEscape(tag)
	answered, body, err := r.fetch(ctx, http.MethodGet, address, header)
	if isStatus(err, http.StatusUnauthorized) {
		bearer, tokenErr := r.anonymousToken(ctx, chart, answered.Get(authenticate))
		if tokenErr != nil {
			return nil, "", tokenErr
		}
		header.Set("Authorization", "Bearer "+bearer)
		_, body, err = r.fetch(ctx, http.MethodGet, address, header)
	}
	if err != nil {
		return nil, "", err
	}
	var manifest struct {
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil, "", fmt.Errorf("malformed manifest: %w", err)
	}
	for _, layer := range manifest.Layers {
		if layer.MediaType != chartLayer || !strings.HasPrefix(layer.Digest, digestAlgorithm) {
			continue
		}
		header.Del("Accept")
		_, content, err := r.fetch(ctx, http.MethodGet, base+"/blobs/"+layer.Digest, header)
		return content, layer.Digest, err
	}
	return nil, "", fmt.Errorf("%w: it is not a chart", errUnsupported)
}

// SourceArchive downloads a public GitHub repository at one commit.
func (r *Resolver) SourceArchive(ctx context.Context, repository, commit string) ([]byte, error) {
	owner, name, _ := strings.Cut(repository, "/")
	_, content, err := r.fetch(ctx, http.MethodGet, join(gitHubArchives, owner, name, "tar.gz", commit), nil)
	if err != nil {
		return nil, fmt.Errorf("download %s at %s: %w", repository, commit, err)
	}
	return content, nil
}

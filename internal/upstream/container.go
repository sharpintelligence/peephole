package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	hubHost         = "docker.io"
	hubRegistry     = "registry-1.docker.io"
	hubLibrary      = "library/"
	digestHeader    = "Docker-Content-Digest"
	authenticate    = "WWW-Authenticate"
	secureScheme    = "https://"
	manifestFormats = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
)

var challengeField = regexp.MustCompile(`(realm|service|scope)="([^"]*)"`)

type imageName struct {
	registry   string
	repository string
}

func parseImageName(name string) imageName {
	first, rest, found := strings.Cut(name, "/")
	if !found || !strings.ContainsAny(first, ".:") && first != "localhost" {
		first, rest = hubHost, name
	}
	switch first {
	case hubHost, "index." + hubHost, hubRegistry:
		first = hubHost
		if !strings.Contains(rest, "/") {
			rest = hubLibrary + rest
		}
	}
	return imageName{registry: first, repository: rest}
}

func (n imageName) host() string {
	if n.registry == hubHost {
		return hubRegistry
	}
	return n.registry
}

func (r *Resolver) container(ctx context.Context, update facts.Update) (facts.Release, error) {
	image := parseImageName(update.Package)
	release := facts.Release{Source: secureScheme + image.host() + "/v2/" + image.repository + "/manifests/" + update.NewVersion}
	if update.NewVersion == "" {
		return release, errUnsupported
	}
	current, err := r.tagDigest(ctx, image, release.Source)
	if err != nil {
		return release, err
	}
	release.Content = compareDigest(update.NewDigest, current)
	if image.registry == hubHost && release.Content == facts.ContentMatches {
		release.PublishedAt, err = r.hubPushDate(ctx, image, update)
	}
	return release, err
}

func (r *Resolver) tagDigest(ctx context.Context, image imageName, address string) (string, error) {
	header := http.Header{"Accept": {manifestFormats}}
	answered, _, err := r.fetch(ctx, http.MethodHead, address, header)
	if isStatus(err, http.StatusUnauthorized) {
		var bearer string
		bearer, err = r.anonymousToken(ctx, image, answered.Get(authenticate))
		if err != nil {
			return "", err
		}
		header.Set("Authorization", "Bearer "+bearer)
		answered, _, err = r.fetch(ctx, http.MethodHead, address, header)
	}
	if isStatus(err, http.StatusUnauthorized) || isStatus(err, http.StatusForbidden) {
		return "", fmt.Errorf("%w: access denied", errUnsupported)
	}
	if err != nil {
		return "", err
	}
	return answered.Get(digestHeader), nil
}

func isStatus(err error, status int) bool {
	var failure statusError
	return errors.As(err, &failure) && int(failure) == status
}

func (r *Resolver) anonymousToken(ctx context.Context, image imageName, challenge string) (string, error) {
	fields := map[string]string{}
	for _, match := range challengeField.FindAllStringSubmatch(challenge, -1) {
		fields[match[1]] = match[2]
	}
	realm, err := url.Parse(fields["realm"])
	if err != nil || realm.Host == "" {
		return "", fmt.Errorf("%w: no anonymous access", errUnsupported)
	}
	query := realm.Query()
	query.Set("service", fields["service"])
	query.Set("scope", "repository:"+image.repository+":pull")
	realm.RawQuery = query.Encode()
	_, body, err := r.fetch(ctx, http.MethodGet, realm.String(), nil)
	if isStatus(err, http.StatusUnauthorized) || isStatus(err, http.StatusForbidden) {
		return "", fmt.Errorf("%w: no anonymous access", errUnsupported)
	}
	if err != nil {
		return "", err
	}
	var issued struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &issued); err != nil {
		return "", fmt.Errorf("malformed token answer: %w", err)
	}
	if issued.Token == "" {
		return issued.AccessToken, nil
	}
	return issued.Token, nil
}

func (r *Resolver) hubPushDate(ctx context.Context, image imageName, update facts.Update) (*time.Time, error) {
	namespace, name, _ := strings.Cut(image.repository, "/")
	var tag struct {
		Digest   string     `json:"digest"`
		PushedAt *time.Time `json:"tag_last_pushed"`
	}
	err := r.fetchJSON(ctx, join(r.endpoints.DockerHub, "v2", "namespaces", namespace, "repositories", name, "tags", update.NewVersion), &tag)
	if isMissing(err) {
		return nil, nil
	}
	if err != nil || tag.Digest != update.NewDigest {
		return nil, err
	}
	return tag.PushedAt, nil
}

func (r *Resolver) helm(ctx context.Context, update facts.Update) (facts.Release, error) {
	release := facts.Release{Source: update.Registry + "/index.yaml", Content: facts.ContentUnverified}
	if !strings.HasPrefix(update.Registry, secureScheme) {
		return release, errUnsupported
	}
	_, body, err := r.fetch(ctx, http.MethodGet, release.Source, nil)
	if err != nil {
		return release, err
	}
	var index struct {
		Entries map[string][]struct {
			Version    string    `yaml:"version"`
			Created    time.Time `yaml:"created"`
			Deprecated bool      `yaml:"deprecated"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(body, &index); err != nil {
		return release, fmt.Errorf("malformed chart index: %w", err)
	}
	var others []candidate
	found := false
	for _, chart := range index.Entries[update.Package] {
		others = append(others, candidate{version: chart.Version, at: chart.Created})
		if chart.Version != update.NewVersion {
			continue
		}
		found = true
		if !chart.Created.IsZero() {
			release.ClaimedAt = &chart.Created
		}
		if chart.Deprecated {
			release.Withdrawn = "deprecated"
		}
	}
	if !found {
		return release, errMissing
	}
	if release.ClaimedAt != nil {
		release.SupersededBy = replacement(update.NewVersion, *release.ClaimedAt, others)
	}
	return release, nil
}

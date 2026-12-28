package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/pypi"
)

const (
	wheelKind         = "bdist_wheel"
	sourceArchiveKind = "sdist"
)

// packageRecorder stands between the client of pypi.org and the network. It
// asks pypi.org with a client of its own, takes back what was uploaded after
// the moment of the case, and passes on exactly the text the case keeps. What
// pypi.org does not date becomes a gap. moves names the version each package
// moves to: of the list of versions, only it and those that can replace it are
// kept, because pypi.org is asked when each of these was uploaded.
type packageRecorder struct {
	client   *pypi.Client
	moment   func() time.Time
	gap      func(format string, values ...any)
	fail     func(error)
	moves    map[string]string
	releases map[string]pypi.Release
	answers  map[string]string
}

type keptRelease struct {
	Info            keptInfo             `json:"info"`
	Files           []keptFile           `json:"urls"`
	Vulnerabilities *[]keptVulnerability `json:"vulnerabilities,omitempty"`
}

type keptInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Yanked  bool   `json:"yanked"`
}

type keptFile struct {
	URL      string      `json:"url"`
	Kind     string      `json:"packagetype"`
	Size     int64       `json:"size"`
	Uploaded string      `json:"upload_time_iso_8601"`
	Yanked   bool        `json:"yanked"`
	Digests  keptDigests `json:"digests"`
}

type keptDigests struct {
	SHA256 string `json:"sha256"`
}

type keptVulnerability struct {
	ID string `json:"id"`
}

type keptVersions struct {
	Versions []string `json:"versions"`
}

func (r *recorder) newPackageRecorder() *packageRecorder {
	return &packageRecorder{
		client: pypi.NewClient(r.origin.HTTP), moment: r.moment, gap: r.gap, fail: func(err error) { r.failures = append(r.failures, err) },
		moves: map[string]string{}, releases: map[string]pypi.Release{}, answers: map[string]string{},
	}
}

// RoundTrip implements http.RoundTripper. What pypi.org lacks or does not
// answer today says nothing about the moment of the case, so either ends the
// recording.
func (p *packageRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	name, held := packageFile(request)
	if !held {
		return nil, fmt.Errorf("%w: %s", errNoNetwork, request.URL)
	}
	content, recorded := p.answers[name]
	if !recorded {
		answer, err := p.ask(request.Context(), name)
		if err != nil {
			err = fmt.Errorf("pypi.org does not say what it answered then: %w", err)
			p.fail(err)
			return nil, err
		}
		encoded, err := json.MarshalIndent(answer, "", "  ")
		if err != nil {
			return nil, err
		}
		content = string(encoded) + "\n"
		p.answers[name] = content
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader([]byte(content))), ContentLength: int64(len(content)), Request: request}, nil
}

func (p *packageRecorder) ask(ctx context.Context, file string) (any, error) {
	path := strings.TrimSuffix(file, answerSuffix)
	if name, isIndex := strings.CutPrefix(path, packageIndex); isIndex {
		return p.versionsThen(ctx, name)
	}
	name, version, _ := strings.Cut(strings.TrimPrefix(path, packageReleases), "/")
	return p.releaseThen(ctx, name, version)
}

func (p *packageRecorder) release(ctx context.Context, name, version string) (pypi.Release, error) {
	key := name + " " + version
	if known, asked := p.releases[key]; asked {
		return known, nil
	}
	found, err := p.client.Release(ctx, name, version)
	if err == nil {
		p.releases[key] = found
	}
	return found, err
}

// releaseThen is the answer about a version without the files that were
// uploaded later.
func (p *packageRecorder) releaseThen(ctx context.Context, name, version string) (keptRelease, error) {
	found, err := p.release(ctx, name, version)
	if err != nil {
		return keptRelease{}, err
	}
	then := keptRelease{Info: keptInfo{Name: name, Version: version}, Files: []keptFile{}}
	yanked := found.Yanked
	for _, file := range found.Files {
		if file.UploadedAt.After(p.moment()) {
			continue
		}
		yanked = yanked || file.Yanked
		kind := sourceArchiveKind
		if file.Wheel {
			kind = wheelKind
		}
		then.Files = append(then.Files, keptFile{URL: file.URL, Kind: kind, Size: file.Size, Uploaded: file.UploadedAt.Format(time.RFC3339Nano), Digests: keptDigests{SHA256: file.SHA256}})
	}
	if yanked {
		p.gap("%s %s or one of its files is yanked today, and pypi.org does not say since when; set yanked in %s if it was so then", name, version, PyPIName)
	}
	if found.VulnerabilitiesUnknown != "" {
		p.gap("the known vulnerabilities of %s %s are not recorded: %s", name, version, found.VulnerabilitiesUnknown)
		return then, nil
	}
	p.gap("the known vulnerabilities in %s are those pypi.org lists today, and it does not say since when; correct them if they were others then", PyPIName)
	known := []keptVulnerability{}
	for _, id := range found.Vulnerabilities {
		known = append(known, keptVulnerability{ID: id})
	}
	then.Vulnerabilities = &known
	return then, nil
}

// versionsThen is the list of versions, cut down to the one the package moves
// to and those that can replace it and had a file by then.
func (p *packageRecorder) versionsThen(ctx context.Context, name string) (keptVersions, error) {
	listed, err := p.client.Versions(ctx, name)
	if err != nil {
		return keptVersions{}, err
	}
	moved := p.moves[name]
	then := keptVersions{Versions: []string{moved}}
	for _, follower := range pypi.Followers(moved, listed) {
		found, err := p.release(ctx, name, follower)
		if err != nil && !errors.Is(err, pypi.ErrMissing) && !errors.Is(err, pypi.ErrAnother) {
			return keptVersions{}, err
		}
		uploaded, dated := found.FirstUploaded()
		switch {
		case !dated:
			p.gap("pypi.org lists %s %s and does not say when a file of it was uploaded, so it is left out; add it to %s if it was there", name, follower, PyPIName)
		case !uploaded.After(p.moment()):
			then.Versions = append(then.Versions, follower)
		}
	}
	return then, nil
}

// files are the recorded answers by their path in the case.
func (p *packageRecorder) files() map[string][]byte {
	found := map[string][]byte{}
	for name, content := range p.answers {
		found[serviceKey(PyPIName, name)] = []byte(content)
	}
	return found
}

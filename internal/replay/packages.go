package replay

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Names inside the directory PyPIName of a case.
const (
	packageReleases = "releases/"
	packageIndex    = "index/"
	answerSuffix    = ".json"
)

const (
	releasePathParts = 4
	indexPathParts   = 2
)

var (
	releaseAnswer = regexp.MustCompile(`^releases/[a-z0-9]+(?:-[a-z0-9]+)*/[0-9]+(?:\.[0-9]+)*(?:\.post[0-9]+)?\.json$`)
	indexAnswer   = regexp.MustCompile(`^index/[a-z0-9]+(?:-[a-z0-9]+)*\.json$`)
)

// packageFile names the file below PyPIName that holds the answer of pypi.org
// to a request: about one version of a package, or the list of its versions.
// Any other request gets its own path, which no case can hold.
func packageFile(request *http.Request) string {
	path := strings.TrimPrefix(request.URL.Path, "/")
	parts := strings.Split(path, "/")
	switch {
	case len(parts) == releasePathParts && parts[0] == "pypi" && parts[3] == "json":
		return packageReleases + parts[1] + "/" + parts[2] + answerSuffix
	case len(parts) == indexPathParts+1 && parts[0] == "simple" && parts[2] == "":
		return packageIndex + parts[1] + answerSuffix
	default:
		return path
	}
}

// unaskedPackages lists what the case records of pypi.org and nothing asked for.
func (p *playback) unaskedPackages() []string {
	var unused []string
	for _, name := range slices.Sorted(maps.Keys(p.recorded.packages)) {
		if !p.used[serviceKey(PyPIName, name)] {
			unused = append(unused, "nothing asks for "+serviceKey(PyPIName, name))
		}
	}
	return unused
}

type datedRelease struct {
	Files []struct {
		Uploaded string `json:"upload_time_iso_8601"`
	} `json:"urls"`
}

// readPackages checks the files below PyPIName: only the two kinds of answer
// that pypi.org is asked for, each of them JSON, and no file of a release
// uploaded after asOf. An upload time that cannot be read is no date: the
// client leaves such a file out.
func readPackages(files map[string]string, asOf time.Time) error {
	for _, name := range slices.Sorted(maps.Keys(files)) {
		var err error
		switch {
		case releaseAnswer.MatchString(name):
			var release datedRelease
			if err = json.Unmarshal([]byte(files[name]), &release); err != nil {
				break
			}
			for _, file := range release.Files {
				if uploaded, readErr := time.Parse(time.RFC3339Nano, file.Uploaded); readErr == nil && uploaded.After(asOf) {
					err = errAfterTheCase
				}
			}
		case indexAnswer.MatchString(name):
			var index struct{}
			err = json.Unmarshal([]byte(files[name]), &index)
		default:
			err = errStrangeFile
		}
		if err != nil {
			return fmt.Errorf("%s: %w", serviceKey(PyPIName, name), err)
		}
	}
	return nil
}

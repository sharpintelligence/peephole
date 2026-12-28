package replay

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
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
// No file holds the answer to any other request.
func packageFile(request *http.Request) (name string, held bool) {
	parts := strings.Split(strings.TrimPrefix(request.URL.Path, "/"), "/")
	switch {
	case len(parts) == releasePathParts && parts[0] == "pypi" && parts[3] == "json":
		return packageReleases + parts[1] + "/" + parts[2] + answerSuffix, true
	case len(parts) == indexPathParts+1 && parts[0] == "simple" && parts[2] == "":
		return packageIndex + parts[1] + answerSuffix, true
	default:
		return "", false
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
	return append(unused, p.unaskedAbsences(PyPIName)...)
}

type datedRelease struct {
	Info struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"info"`
	Files []struct {
		Uploaded string `json:"upload_time_iso_8601"`
	} `json:"urls"`
}

var errAnotherRelease = errors.New("is not the answer about the package and version of its path")

// readPackages checks the files below PyPIName: only the two kinds of answer
// that pypi.org is asked for, each of them JSON, an answer about a version
// naming the package and the version of its path, and no file of a release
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
			parts := strings.Split(strings.TrimSuffix(name, answerSuffix), "/")
			if !facts.PyPI.SamePackage(release.Info.Name, parts[1]) || release.Info.Version != parts[2] {
				err = errAnotherRelease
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

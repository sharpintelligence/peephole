package replay

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/pypi"
)

const sumsDirectory = sumsName + "/"

var errNoAnswer = errors.New("the case says that the service did not answer")

// absences are the paths of NotFound and then those of NoAnswer.
func (c *Case) absences() []string {
	return slices.Concat(c.NotFound, c.NoAnswer)
}

func (c *Case) absentBelow(directory string) []string {
	return slices.DeleteFunc(c.absences(), func(path string) bool { return !strings.HasPrefix(path, directory+"/") })
}

// checkAbsences refuses a listed path that no service has, that is listed
// twice, or that the case records as well.
func (c *Case) checkAbsences() error {
	seen := map[string]bool{}
	for _, path := range c.absences() {
		recorded, err := c.records(path)
		switch {
		case err != nil:
		case recorded:
			err = errors.New("is recorded, so not_found and no_answer cannot list it")
		case seen[path]:
			err = errors.New("is listed twice in not_found and no_answer")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		seen[path] = true
	}
	return nil
}

// records reports whether the case has the content of a path, and refuses a
// path that none of the services has.
func (c *Case) records(path string) (bool, error) {
	directory, name, _ := strings.Cut(path, "/")
	switch {
	case directory == PyPIName && (releaseAnswer.MatchString(name) || indexAnswer.MatchString(name)):
		_, recorded := c.packages[name]
		return recorded, nil
	case directory != GoName:
		return false, errStrangeFile
	case strings.HasPrefix(name, sumsDirectory):
		subject, err := unescape(strings.TrimPrefix(name, sumsDirectory))
		if err != nil || module.Check(subject.Path, subject.Version) != nil {
			return false, errors.New("is of no version of a module")
		}
		_, recorded := c.sums[subject]
		return recorded, nil
	case strings.HasPrefix(name, proxyDirectory):
		if _, err := checkProxyPath(strings.TrimPrefix(name, proxyDirectory)); err != nil {
			return false, err
		}
	case name != databaseState && name != databaseModules && !isVulnerability(name):
		return false, errStrangeFile
	}
	_, recorded := c.services[name]
	return recorded, nil
}

// pathInCase names the path of a case that stands for a request, as NotFound
// and NoAnswer list it. Nothing stands for the log of the checksum database
// itself, only for a version that is looked up in it.
func pathInCase(request *http.Request) (path string, named bool) {
	asked := strings.TrimPrefix(request.URL.Path, "/")
	switch request.URL.Host {
	case proxyHost:
		return serviceKey(GoName, proxyDirectory+asked), true
	case vulnerabilityHost:
		return serviceKey(GoName, vulnerabilityDirectory+asked), true
	case checksumHost:
		subject, isLookup := strings.CutPrefix(asked, lookupDirectory)
		return serviceKey(GoName, sumsDirectory+subject), isLookup
	case pypi.Host:
		name, held := packageFile(request)
		return serviceKey(PyPIName, name), held
	default:
		return "", false
	}
}

func (p *playback) unaskedAbsences(directory string) []string {
	var unused []string
	for _, path := range p.recorded.absentBelow(directory) {
		if !p.used[path] {
			unused = append(unused, "nothing asks for "+path+", which not_found or no_answer lists")
		}
	}
	return unused
}

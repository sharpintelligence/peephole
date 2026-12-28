package replay

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"

	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/govulndb"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

// Names inside the directory GoName of a case.
const (
	sumsName               = "sums"
	proxyDirectory         = "proxy/"
	vulnerabilityDirectory = "vulnerabilities/"
	versionsDirectory      = "/@v/"
	versionList            = "list"
	latestVersion          = "/@latest"
	infoSuffix             = ".info"
	moduleFileSuffix       = ".mod"
	entrySuffix            = ".json"
	entryDirectory         = vulnerabilityDirectory + "ID/"
	databaseState          = vulnerabilityDirectory + "index/db.json"
	databaseModules        = vulnerabilityDirectory + "index/modules.json"
)

// Hosts that stand for the three services for Go modules in a replay. They
// cannot exist. pypi.org is asked for under its own name, which its client
// fixes, and answered from the case like them.
const (
	proxyHost         = "proxy.replay.invalid"
	checksumHost      = "sums.replay.invalid"
	vulnerabilityHost = "vulnerabilities.replay.invalid"
	serviceScheme     = "https://"
)

const (
	sumFields        = 3
	sumOfModuleFile  = "/go.mod"
	sumHashPrefix    = "h1:"
	sumHashBytes     = 32
	sumLineBreak     = "\n"
	hashesOfAVersion = 2
)

var errNoNetwork = errors.New("a replay reaches no network")

// goServices answers for the module proxy, the checksum database and the
// vulnerability database of Go, and for pypi.org, from the files of a case.
// The proxy, the vulnerability database and pypi.org serve their files byte
// for byte. The checksum
// database is a log of the recorded hashes that is signed with a key made for
// this one replay, so the client verifies it like the real one. What the case
// lists in NotFound is answered with that status, and what it lists in NoAnswer
// fails like a broken connection. Nothing else is answered: a path that is
// neither recorded nor listed fails too, and the case lacks it.
type goServices struct {
	answers *playback
	log     http.Handler
}

// goClients are the production clients of the services, which ask goServices
// instead of the network. Releases also looks up actions and the
// repositories of modules, in what the case records of them.
type goClients struct {
	modules         *gomodule.Client
	releases        *upstream.Resolver
	vulnerabilities *govulndb.Enricher
	packages        *pypi.Enricher
}

func newGoClients(answers *playback, rules *policy.Policy) (goClients, error) {
	signer, verifier, err := note.GenerateKey(rand.Reader, checksumHost)
	if err != nil {
		return goClients{}, err
	}
	services := &goServices{answers: answers}
	services.log = sumdb.NewServer(sumdb.NewTestServer(signer, services.hashes))
	client := &http.Client{Transport: services}
	now := func() time.Time { return answers.recorded.AsOf }
	modules := gomodule.NewClient(gomodule.Options{HTTP: client, Proxy: serviceScheme + proxyHost, ChecksumDatabase: serviceScheme + checksumHost, Keys: []string{verifier}})
	packages := pypi.NewClient(client)
	return goClients{
		modules:         modules,
		releases:        upstream.New(client, "", now).WithModules(modules).WithPackages(packages).WithActions(actionAnswers{answers: answers}).WithReleaseRepositories(releaseRepositories{sources: answers}, rules.ReleaseRepository),
		vulnerabilities: &govulndb.Enricher{HTTP: client, Database: serviceScheme + vulnerabilityHost, States: &govulndb.HeldStates{}, Now: now},
		packages:        &pypi.Enricher{Client: packages, Now: now},
	}, nil
}

// hashes returns the record of the log for one version.
func (s *goServices) hashes(path, version string) ([]byte, error) {
	subject := module.Version{Path: path, Version: version}
	lines, recorded := s.answers.recorded.sums[subject]
	if !recorded {
		return nil, s.answers.lacks("%s/%s has no hashes of %s", GoName, sumsName, subject)
	}
	s.answers.used[sumKey(subject)] = true
	return []byte(lines), nil
}

// file returns a recorded file of the services for Go modules, or of
// pypi.org.
func (s *goServices) file(directory, name string) ([]byte, error) {
	files := s.answers.recorded.services
	if directory == PyPIName {
		files = s.answers.recorded.packages
	}
	content, recorded := files[name]
	if !recorded {
		return nil, s.answers.lacks("%s is asked for and not there", serviceKey(directory, name))
	}
	s.answers.used[serviceKey(directory, name)] = true
	return []byte(content), nil
}

// RoundTrip implements http.RoundTripper. Only a path that the case lists as
// not found gets a status other than 200, because the clients take that one for
// a fact about a module or package.
func (s *goServices) RoundTrip(request *http.Request) (*http.Response, error) {
	if path, named := pathInCase(request); named {
		switch recorded := s.answers.recorded; {
		case slices.Contains(recorded.NotFound, path):
			s.answers.used[path] = true
			return answeredWith(request, http.StatusNotFound, nil), nil
		case slices.Contains(recorded.NoAnswer, path):
			s.answers.used[path] = true
			return nil, fmt.Errorf("%w: %s", errNoAnswer, path)
		}
	}
	var content []byte
	var err error
	path := strings.TrimPrefix(request.URL.Path, "/")
	switch request.URL.Host {
	case proxyHost:
		content, err = s.file(GoName, proxyDirectory+path)
	case vulnerabilityHost:
		content, err = s.file(GoName, vulnerabilityDirectory+path)
	case pypi.Host:
		if name, held := packageFile(request); held {
			content, err = s.file(PyPIName, name)
		} else {
			err = s.answers.lacks("%s is asked for %s, which no case holds", pypi.Host, request.URL.Path)
		}
	case checksumHost:
		content, err = s.signed(request)
	default:
		err = fmt.Errorf("%w: %s", errNoNetwork, request.URL.Host)
	}
	if err != nil {
		return nil, err
	}
	return answered(request, content), nil
}

func answered(request *http.Request, content []byte) *http.Response {
	return answeredWith(request, http.StatusOK, content)
}

func answeredWith(request *http.Request, status int, content []byte) *http.Response {
	return &http.Response{
		Status: http.StatusText(status), StatusCode: status, Proto: request.Proto, ProtoMajor: request.ProtoMajor, ProtoMinor: request.ProtoMinor,
		Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(content)), ContentLength: int64(len(content)), Request: request,
	}
}

// signed returns what the checksum log answers. The log is made for tests
// and panics when it is asked for more than it has, which a client that
// verifies it never does.
func (s *goServices) signed(request *http.Request) (content []byte, err error) {
	defer func() {
		if failure := recover(); failure != nil {
			err = fmt.Errorf("the checksum log of the replay cannot answer %s: %v", request.URL.Path, failure)
		}
	}()
	var written answer
	s.log.ServeHTTP(&written, request)
	if written.status != http.StatusOK {
		return nil, fmt.Errorf("the checksum log of the replay cannot answer %s: %s", request.URL.Path, strings.TrimSpace(written.body.String()))
	}
	return written.body.Bytes(), nil
}

// answer collects what the checksum log writes.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header {
	if a.header == nil {
		a.header = http.Header{}
	}
	return a.header
}

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answer) Write(content []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(content)
}

func serviceKey(directory, name string) string {
	return directory + "/" + name
}

func sumKey(subject module.Version) string {
	return GoName + "/" + sumsName + " " + subject.String()
}

// unasked lists what the case records of the services for Go modules and
// nothing asked for.
func (p *playback) unasked() []string {
	var unused []string
	for _, name := range slices.Sorted(maps.Keys(p.recorded.services)) {
		if name != sumsName && !p.used[serviceKey(GoName, name)] {
			unused = append(unused, "nothing asks for "+serviceKey(GoName, name))
		}
	}
	for _, subject := range slices.SortedFunc(maps.Keys(p.recorded.sums), func(first, second module.Version) int { return strings.Compare(first.String(), second.String()) }) {
		if !p.used[sumKey(subject)] {
			unused = append(unused, fmt.Sprintf("nothing asks for the hashes of %s in %s/%s", subject, GoName, sumsName))
		}
	}
	return append(unused, p.unaskedAbsences(GoName)...)
}

// readServices checks the files below GoName: only the paths the three
// services have, and no date after asOf. It returns the record of each version
// in the checksum database.
func readServices(files map[string]string, asOf time.Time) (map[module.Version]string, error) {
	var sums map[module.Version]string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		var dates []time.Time
		var err error
		if name == sumsName {
			sums, err = parseSums(files[name])
		} else {
			dates, err = datesIn(name, files[name])
		}
		if err == nil && slices.ContainsFunc(dates, func(date time.Time) bool { return date.After(asOf) }) {
			err = errAfterTheCase
		}
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", GoName, name, err)
		}
	}
	return sums, nil
}

type datedEntry struct {
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn"`
}

type datedModule struct {
	Vulnerabilities []datedEntry `json:"vulns"`
}

type datedVersion struct {
	Time time.Time
}

var (
	errStrangeFile  = errors.New("does not belong to a case")
	errAfterTheCase = errors.New("has a date after as_of")
)

// datesIn returns the dates a file of a service states, and refuses a file
// that none of the services has.
func datesIn(name, content string) ([]time.Time, error) {
	var entries []datedEntry
	switch {
	case strings.HasPrefix(name, proxyDirectory):
		return datesInProxy(strings.TrimPrefix(name, proxyDirectory), content)
	case name == databaseModules:
		var modules []datedModule
		if err := json.Unmarshal([]byte(content), &modules); err != nil {
			return nil, err
		}
		for _, listed := range modules {
			entries = append(entries, listed.Vulnerabilities...)
		}
	case name == databaseState, isVulnerability(name):
		var entry datedEntry
		if err := json.Unmarshal([]byte(content), &entry); err != nil {
			return nil, err
		}
		entries = []datedEntry{entry}
	default:
		return nil, errStrangeFile
	}
	var dates []time.Time
	for _, entry := range entries {
		dates = append(dates, entry.Modified)
		if entry.Withdrawn != nil {
			dates = append(dates, *entry.Withdrawn)
		}
	}
	return dates, nil
}

func isVulnerability(name string) bool {
	id, isEntry := strings.CutPrefix(name, entryDirectory)
	return isEntry && strings.HasSuffix(id, entrySuffix) && !strings.Contains(id, "/")
}

func datesInProxy(name, content string) ([]time.Time, error) {
	dated, err := checkProxyPath(name)
	if err != nil || !dated {
		return nil, err
	}
	return dateOfVersion(content)
}

// checkProxyPath refuses a path that a module proxy does not have, and reports
// whether the file there states a date.
func checkProxyPath(name string) (dated bool, err error) {
	if escaped, isLatest := strings.CutSuffix(name, latestVersion); isLatest {
		if _, err := module.UnescapePath(escaped); err != nil {
			return false, errStrangeFile
		}
		return true, nil
	}
	escaped, file, found := strings.Cut(name, versionsDirectory)
	path, err := module.UnescapePath(escaped)
	if !found || err != nil {
		return false, errStrangeFile
	}
	if file == versionList {
		return false, nil
	}
	escapedVersion, isInfo := strings.CutSuffix(file, infoSuffix)
	if !isInfo {
		var isModuleFile bool
		if escapedVersion, isModuleFile = strings.CutSuffix(file, moduleFileSuffix); !isModuleFile {
			return false, errStrangeFile
		}
	}
	version, err := module.UnescapeVersion(escapedVersion)
	if err != nil || module.Check(path, version) != nil {
		return false, errors.New("is of no version of the module")
	}
	return isInfo, nil
}

func dateOfVersion(content string) ([]time.Time, error) {
	var info datedVersion
	if err := json.Unmarshal([]byte(content), &info); err != nil {
		return nil, err
	}
	return []time.Time{info.Time}, nil
}

// parseSums reads the hashes of the checksum database, written like go.sum.
// Each version has both of its lines, as the database has, joined in the
// order of the database.
func parseSums(text string) (map[module.Version]string, error) {
	body, complete := strings.CutSuffix(text, sumLineBreak)
	if !complete {
		return nil, errors.New("does not end with a line break")
	}
	found := map[module.Version][hashesOfAVersion]string{}
	for line := range strings.SplitSeq(body, sumLineBreak) {
		fields := strings.Split(line, " ")
		if len(fields) != sumFields {
			return nil, fmt.Errorf("has a line that is not a checksum: %s", line)
		}
		version, ofModuleFile := strings.CutSuffix(fields[1], sumOfModuleFile)
		subject := module.Version{Path: fields[0], Version: version}
		if module.Check(subject.Path, subject.Version) != nil || !isHash(fields[2]) {
			return nil, fmt.Errorf("has a line that is not a checksum: %s", line)
		}
		lines, at := found[subject], 0
		if ofModuleFile {
			at = 1
		}
		if lines[at] != "" {
			return nil, fmt.Errorf("lists %s %s twice", fields[0], fields[1])
		}
		lines[at] = line + sumLineBreak
		found[subject] = lines
	}
	sums := map[module.Version]string{}
	for subject, lines := range found {
		if lines[0] == "" || lines[1] == "" {
			return nil, fmt.Errorf("needs the hash of the content and of the go.mod file of %s, as the checksum database has both", subject)
		}
		sums[subject] = lines[0] + lines[1]
	}
	return sums, nil
}

func isHash(text string) bool {
	encoded, known := strings.CutPrefix(text, sumHashPrefix)
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	return known && err == nil && len(decoded) == sumHashBytes && base64.StdEncoding.EncodeToString(decoded) == encoded
}

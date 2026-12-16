package advisory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	osvName          = "osv.dev"
	osvAdvisoryURL   = "https://osv.dev/vulnerability/"
	userAgent        = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxResponseBytes = 32 << 20
	maxPages         = 20
	answerLifetime   = 10 * time.Minute
	maxAnswers       = 5000
)

// PublicOSV is the address of the public OSV API.
const PublicOSV = "https://api.osv.dev"

var (
	errIncomplete = errors.New("incomplete answer from the advisory database")

	ecosystems = map[facts.Datasource]string{facts.NPM: "npm", facts.PyPI: "PyPI", facts.Crates: "crates.io", facts.Go: "Go"}

	databaseSeverities = map[string]facts.Severity{
		"critical": facts.Critical, "high": facts.High, "moderate": facts.Moderate, "medium": facts.Moderate, "low": facts.Low,
	}
)

// OSV looks packages up in the OSV database and remembers the answers for a short time.
type OSV struct {
	http    *http.Client
	address string
	now     func() time.Time

	mutex   sync.Mutex
	answers map[osvQuery]osvAnswer
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package   osvPackage `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type osvAnswer struct {
	findings []Finding
	at       time.Time
}

// NewOSV returns a source for the OSV API at address.
func NewOSV(client *http.Client, address string, now func() time.Time) *OSV {
	return &OSV{http: client, address: address, now: now, answers: map[osvQuery]osvAnswer{}}
}

// Sources returns a map with this source for every datasource OSV covers.
func (o *OSV) Sources() map[facts.Datasource]Source {
	sources := map[facts.Datasource]Source{}
	for datasource := range ecosystems {
		sources[datasource] = o
	}
	return sources
}

// Scan implements Source.
func (o *OSV) Scan(ctx context.Context, _ string, update facts.Update) (Scan, error) {
	after, err := o.lookup(ctx, update, update.NewVersion)
	if err != nil {
		return Scan{}, err
	}
	result := Scan{Scanner: osvName, ScannedAt: after.at, DataFrom: after.at, After: after.findings}
	if update.OldVersion == "" {
		return result, nil
	}
	before, err := o.lookup(ctx, update, update.OldVersion)
	if err != nil {
		return Scan{}, err
	}
	result.Before = before.findings
	if before.at.Before(result.DataFrom) {
		result.DataFrom = before.at
	}
	return result, nil
}

func (o *OSV) lookup(ctx context.Context, update facts.Update, wanted string) (osvAnswer, error) {
	if _, valid := version.Parse(wanted); !valid || version.Trim(wanted) != wanted {
		return osvAnswer{}, &UnscannedError{Reason: reasonNoVersion}
	}
	name := update.Package
	if update.Datasource == facts.PyPI {
		name = update.Datasource.Canonical(name)
	}
	query := osvQuery{Package: osvPackage{Name: name, Ecosystem: ecosystems[update.Datasource]}, Version: strings.TrimPrefix(wanted, "v")}
	o.mutex.Lock()
	known, found := o.answers[query]
	o.mutex.Unlock()
	if found && o.now().Before(known.at.Add(answerLifetime)) {
		return known, nil
	}
	answer := osvAnswer{at: o.now()}
	findings, err := o.ask(ctx, query)
	if err != nil {
		return osvAnswer{}, err
	}
	answer.findings = findings
	o.mutex.Lock()
	defer o.mutex.Unlock()
	if len(o.answers) >= maxAnswers {
		clear(o.answers)
	}
	o.answers[query] = answer
	return answer, nil
}

type osvPage struct {
	Vulnerabilities []struct {
		ID               string     `json:"id"`
		Aliases          []string   `json:"aliases"`
		Withdrawn        *time.Time `json:"withdrawn"`
		DatabaseSpecific struct {
			Severity any `json:"severity"`
		} `json:"database_specific"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

func (o *OSV) ask(ctx context.Context, query osvQuery) ([]Finding, error) {
	var findings []Finding
	for range maxPages {
		var page osvPage
		if err := o.post(ctx, query, &page); err != nil {
			return nil, err
		}
		for _, entry := range page.Vulnerabilities {
			if entry.ID == "" {
				return nil, fmt.Errorf("%w: an advisory has no identifier", errIncomplete)
			}
			if entry.Withdrawn != nil {
				continue
			}
			severity, _ := entry.DatabaseSpecific.Severity.(string)
			findings = append(findings, Finding{
				ID: entry.ID, Aliases: entry.Aliases, Severity: parseSeverity(severity), Package: query.Package.Name, URL: osvAdvisoryURL + entry.ID,
			})
		}
		if page.NextPageToken == "" {
			return findings, nil
		}
		query.PageToken = page.NextPageToken
	}
	return nil, fmt.Errorf("%w: more than %d pages", errIncomplete, maxPages)
}

func parseSeverity(text string) facts.Severity {
	if severity, known := databaseSeverities[strings.ToLower(text)]; known {
		return severity
	}
	return facts.Unrated
}

func (o *OSV) post(ctx context.Context, query osvQuery, out *osvPage) error {
	payload, err := json.Marshal(query)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, o.address+"/v1/query", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", userAgent)
	response, err := o.http.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", errIncomplete, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxResponseBytes {
		return fmt.Errorf("%w: it is too large", errIncomplete)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: %w", errIncomplete, err)
	}
	return nil
}

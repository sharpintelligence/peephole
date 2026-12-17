package facts

import "time"

// Severity of an advisory.
type Severity string

// Severities, as advisory databases name them. Unrated means that no database says.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Moderate Severity = "moderate"
	Low      Severity = "low"
	Unrated  Severity = "unknown"
)

var severityRanks = map[Severity]int{Low: 1, Moderate: 2, High: 3, Critical: 4}

// Rank orders severities. Anything unrated ranks above critical, because nothing says that it is harmless.
func (s Severity) Rank() int {
	if rank, rated := severityRanks[s]; rated {
		return rank
	}
	return len(severityRanks) + 1
}

// Rated reports whether a database gave a severity.
func (s Severity) Rated() bool {
	_, rated := severityRanks[s]
	return rated
}

// Advisory is one published vulnerability in one package. Package is the
// vulnerable package itself, which for an image is one inside it. Aliases are
// other names of the same vulnerability.
type Advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity Severity `json:"severity"`
	Package  string   `json:"package"`
	URL      string   `json:"url,omitempty"`
}

// UpdateKey names one update within a change.
type UpdateKey struct {
	Datasource Datasource `json:"datasource"`
	Registry   string     `json:"registry,omitempty"`
	Package    string     `json:"package"`
	OldVersion string     `json:"old_version,omitempty"`
	NewVersion string     `json:"new_version,omitempty"`
	OldDigest  string     `json:"old_digest,omitempty"`
	NewDigest  string     `json:"new_digest,omitempty"`
}

// Key returns what tells this update apart from the others in its change.
func (u Update) Key() UpdateKey {
	return UpdateKey{
		Datasource: u.Datasource, Registry: u.Registry, Package: u.Package,
		OldVersion: u.OldVersion, NewVersion: u.NewVersion, OldDigest: u.OldDigest, NewDigest: u.NewDigest,
	}
}

// AdvisoryReport holds one entry for each update that was looked at. An
// update without an entry was not scanned.
type AdvisoryReport struct {
	Updates []UpdateAdvisories `json:"updates"`
}

// UpdateAdvisories compares what a scanner reports for the old and the new
// version. If Unscanned is set it says why there is no result, and the lists
// mean nothing. DataFrom is how recent the advisory data is. Fixed is
// information, not proof. Lost is what disappeared from the image, as a fact.
// Unreadable says what the scanner could judge in the old version only, and
// Broken which program is missing although something starts it. NotJudged
// says what could not be established.
type UpdateAdvisories struct {
	Update     UpdateKey  `json:"update"`
	Unscanned  string     `json:"unscanned,omitempty"`
	Scanner    string     `json:"scanner,omitempty"`
	ScannedAt  time.Time  `json:"scanned_at,omitzero"`
	DataFrom   time.Time  `json:"data_from,omitzero"`
	Fixed      []Advisory `json:"fixed,omitempty"`
	Introduced []Advisory `json:"introduced,omitempty"`
	Unchanged  []Advisory `json:"unchanged,omitempty"`
	Lost       []string   `json:"lost,omitempty"`
	Unreadable []string   `json:"unreadable,omitempty"`
	Broken     []string   `json:"broken,omitempty"`
	NotJudged  []string   `json:"not_judged,omitempty"`
}

// For returns the entry for an update, however its package name is spelled.
func (r *AdvisoryReport) For(update Update) (UpdateAdvisories, bool) {
	if r == nil {
		return UpdateAdvisories{}, false
	}
	for _, entry := range r.Updates {
		if wanted := update.Key(); wanted.Datasource.SamePackage(entry.Update.Package, wanted.Package) {
			wanted.Package = entry.Update.Package
			if entry.Update == wanted {
				return entry, true
			}
		}
	}
	return UpdateAdvisories{}, false
}

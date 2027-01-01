package facts

import "slices"

// Reversibility says whether going back to the previous version restores the previous state.
type Reversibility string

// Results of the rollback analysis. Everything except Reversible has to be
// treated as not reversible.
const (
	Reversible    Reversibility = "reversible"
	NotReversible Reversibility = "not-reversible"
	Undetermined  Reversibility = "unknown"
)

// RollbackCode names a reason why an update is not known to be reversible.
// Codes are stable: the decision log and reports use them.
type RollbackCode string

// Codes of changes that a rollback does not undo.
const (
	CRDAdded          RollbackCode = "crd-added"
	CRDRemoved        RollbackCode = "crd-removed"
	CRDChanged        RollbackCode = "crd-changed"
	StatefulChanged   RollbackCode = "stateful-workload-changed"
	StorageChanged    RollbackCode = "storage-changed"
	ImmutableField    RollbackCode = "immutable-field"
	ResourceRemoved   RollbackCode = "resource-removed"
	AccessWidened     RollbackCode = "access-widened"
	MajorVersion      RollbackCode = "major-version"
	MigrationJob      RollbackCode = "migration-job"
	OperatedResource  RollbackCode = "operated-resource-changed"
	ConfigurationUsed RollbackCode = "configuration-changed"
	OperatorChanged   RollbackCode = "operator-changed"
	RaisedByLabel     RollbackCode = "raised-by-label"
	RaisedByReviewer  RollbackCode = "raised-by-reviewer"
	RenderFailed      RollbackCode = "render-failed"
	RenderTimedOut    RollbackCode = "render-timed-out"
	RenderTooLarge    RollbackCode = "render-too-large"
	RenderEmpty       RollbackCode = "render-empty"
	RenderAmbiguous   RollbackCode = "render-ambiguous"
	RenderIncomplete  RollbackCode = "render-incomplete"
	ToolMissing       RollbackCode = "tool-missing"
	WorkerUnavailable RollbackCode = "worker-unavailable"
	LayoutUnsupported RollbackCode = "layout-unsupported"
	SourceUnpinned    RollbackCode = "source-unpinned"
	SourceUnavailable RollbackCode = "source-unavailable"
	PathUnsafe        RollbackCode = "path-unsafe"
	SecretLeftOut     RollbackCode = "secret-left-out"
	NotCovered        RollbackCode = "not-covered"
	VersionUnclear    RollbackCode = "version-unclear"
	NotKnownSafe      RollbackCode = "change-unrecognised"
	NodeAccess        RollbackCode = "node-access"
	ContentNotShown   RollbackCode = "content-not-rendered"
	AccessUnseen      RollbackCode = "access-unseen"
	FilesChanged      RollbackCode = "files-changed"
	MigrationUnclear  RollbackCode = "migration-unclear"
	ReviewerUnsure    RollbackCode = "reviewer-sees-risk"
	TemplateUnseen    RollbackCode = "template-not-rendered"
	MigrationPossible RollbackCode = "migration-possible"
	SourceUnreadable  RollbackCode = "source-unreadable"
	DependencyMissing RollbackCode = "dependency-missing"
)

var irreversibleCodes = []RollbackCode{
	CRDAdded, CRDRemoved, CRDChanged, StatefulChanged, StorageChanged, ImmutableField, ResourceRemoved,
	AccessWidened, MajorVersion, MigrationJob, OperatedResource, ConfigurationUsed, OperatorChanged, RaisedByLabel, RaisedByReviewer,
}

// RollbackReason is one reason. Detail contains text from the pull request or a chart.
type RollbackReason struct {
	Code   RollbackCode `json:"code"`
	Source string       `json:"source,omitempty"`
	Detail string       `json:"detail"`
}

// RenderedSource is one chart or kustomization that was rendered before and
// after. Files lists what changed in it other than versions and images.
type RenderedSource struct {
	Path     string        `json:"path"`
	Release  string        `json:"release,omitempty"`
	Values   []string      `json:"values,omitempty"`
	Added    int           `json:"added"`
	Changed  int           `json:"changed"`
	Removed  int           `json:"removed"`
	LeftOut  []string      `json:"left_out,omitempty"`
	Files    []string      `json:"files,omitempty"`
	Archives []ArchiveUsed `json:"archives,omitempty"`
}

// ArchiveUsed identifies downloaded content by its hash, because a chart version can be published again.
type ArchiveUsed struct {
	Origin string `json:"origin"`
	SHA256 string `json:"sha256"`
}

// RollbackReport is the result of comparing what is deployed before and after
// the change. Diff is untrusted text without Secret values.
type RollbackReport struct {
	Result        Reversibility    `json:"result"`
	Reasons       []RollbackReason `json:"reasons"`
	Rendered      []RenderedSource `json:"rendered"`
	Diff          string           `json:"diff,omitempty"`
	DiffTruncated bool             `json:"diff_truncated,omitempty"`
	Tools         []string         `json:"tools,omitempty"`

	// DeploysNothing means that the policy says so of everything the change
	// updates, and that nothing was rendered.
	DeploysNothing bool `json:"deploys_nothing,omitempty"`
}

// NewRollbackReport returns a report that holds the given reasons.
func NewRollbackReport(reasons ...RollbackReason) *RollbackReport {
	report := &RollbackReport{Result: Reversible, Reasons: []RollbackReason{}, Rendered: []RenderedSource{}}
	report.Raise(reasons...)
	return report
}

// Raise adds reasons. There is no way to take one away.
func (r *RollbackReport) Raise(reasons ...RollbackReason) {
	for _, reason := range reasons {
		if slices.Contains(r.Reasons, reason) {
			continue
		}
		r.Reasons = append(r.Reasons, reason)
		switch {
		case slices.Contains(irreversibleCodes, reason.Code):
			r.Result = NotReversible
		case r.Result != NotReversible:
			r.Result = Undetermined
		}
	}
}

// CanRollBack reports whether the analysis finished and found nothing that a
// rollback leaves behind. It is false for a missing report.
func (r *RollbackReport) CanRollBack() bool {
	return r != nil && r.Result == Reversible && len(r.Reasons) == 0
}

// Clone returns a copy that can be raised without changing r.
func (r *RollbackReport) Clone() *RollbackReport {
	clone := *r
	clone.Reasons = slices.Clone(r.Reasons)
	return &clone
}

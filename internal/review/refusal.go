package review

// RefusalCode names why a runner's request was turned down. Codes are stable.
type RefusalCode string

// Codes a runner can receive.
const (
	Unauthorized       RefusalCode = "unauthorized"
	TooManyFailures    RefusalCode = "too-many-failures"
	Busy               RefusalCode = "busy"
	ReviewUnknown      RefusalCode = "review-unknown"
	ReviewTaken        RefusalCode = "review-unavailable"
	TooManyClaims      RefusalCode = "too-many-claims"
	TooManySubmissions RefusalCode = "too-many-submissions"
	CommitHeld         RefusalCode = "commit-held"
	WrongReview        RefusalCode = "wrong-review"
	TokenUsed          RefusalCode = "token-used"
	TokenExpired       RefusalCode = "token-expired"
	ReviewVoid         RefusalCode = "review-void"
	WrongCommit        RefusalCode = "wrong-commit"
	HeadMoved          RefusalCode = "head-moved"
	HeadUnknown        RefusalCode = "head-unknown"
	TooLarge           RefusalCode = "too-large"
	Malformed          RefusalCode = "malformed"
	UnsupportedMerge   RefusalCode = "unsupported-merge"
	Internal           RefusalCode = "internal"
	Outdated           RefusalCode = "outdated"
)

// Refusal is a request that changed nothing, and why.
type Refusal struct {
	Code    RefusalCode `json:"code"`
	Message string      `json:"message"`
}

// Error implements error.
func (r *Refusal) Error() string {
	return string(r.Code) + ": " + r.Message
}

// Refuse returns a Refusal.
func Refuse(code RefusalCode, message string) *Refusal {
	return &Refusal{Code: code, Message: message}
}

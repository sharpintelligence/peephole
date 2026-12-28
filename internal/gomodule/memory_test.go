package gomodule

import "testing"

func TestMemoryIsLimitedByBytes(t *testing.T) {
	t.Parallel()

	const limit = 10
	answers := newMemory[string](limit)
	for _, step := range []struct {
		key, content string
		known        int
		size         int
	}{{"a", "1234", 1, 4}, {"a", "123456", 1, 6}, {"b", "1234", 2, 10}, {"c", "1", 1, 1}, {"d", "much too long", 1, 13}} {
		answers.put(step.key, []byte(step.content))
		if content, found := answers.get(step.key); !found || string(content) != step.content || len(answers.entries) != step.known || answers.size != step.size {
			t.Errorf("after %q: %q, %d answers of %d bytes, want %d of %d", step.key, content, len(answers.entries), answers.size, step.known, step.size)
		}
	}
}

func TestHeldHeadIsReplacedOnlyByWhoKnowsIt(t *testing.T) {
	t.Parallel()

	held := &heldHeads{heads: map[string][]byte{"key": []byte("first")}}
	for _, step := range []struct {
		old   string
		saved bool
		head  string
	}{{"other", false, "first"}, {"first", true, "next"}} {
		saved, err := held.SaveLogHead(t.Context(), "key", []byte(step.old), []byte("next"))
		if head, _ := held.LogHead(t.Context(), "key"); err != nil || saved != step.saved || string(head) != step.head {
			t.Errorf("from %q: saved %t, head %q, error %v", step.old, saved, head, err)
		}
	}
}

func TestHeldRecordIsTheFirstProof(t *testing.T) {
	t.Parallel()

	held := &heldHeads{forks: map[string]heldFork{}}
	for _, step := range []struct {
		kind, evidence string
		want           string
	}{{markerOfFork, "marked", "marker marked"}, {markerOfFork, "marked again", "marker marked"}, {proofOfFork, "proven", "proof proven"}, {proofOfFork, "proven again", "proof proven"}, {markerOfFork, "marked late", "proof proven"}} {
		saveErr := held.SaveLogFork(t.Context(), "key", step.kind, nil, step.evidence)
		kind, evidence, seenAt, found, err := held.LogFork(t.Context(), "key")
		if saveErr != nil || err != nil || !found || kind+" "+evidence != step.want || seenAt.IsZero() {
			t.Errorf("after the %s %q: %s %q of %v, found %t, errors %v and %v", step.kind, step.evidence, kind, evidence, seenAt, found, saveErr, err)
		}
	}
}

func TestHeadsOfThePublicKeysHaveShortNames(t *testing.T) {
	t.Parallel()

	for index, want := range []string{"sum.golang.org+c987407f", "sum.golang.org+033de0ae"} {
		if got := (&verifiedLog{key: PublicKeys()[index]}).name(); got != want {
			t.Errorf("name = %q, want %q", got, want)
		}
	}
}

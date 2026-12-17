package gomodule

import "testing"

func TestMemoryIsLimited(t *testing.T) {
	t.Parallel()

	const limit = 3
	answers := newMemory[int, string](limit)
	for key := range limit {
		answers.put(key, "answer")
	}
	if _, found := answers.get(0); !found {
		t.Error("an answer is forgotten before the limit")
	}
	answers.put(limit, "one more")
	if _, found := answers.get(0); found || len(answers.entries) != 1 {
		t.Errorf("%d answers are remembered after the limit", len(answers.entries))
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

func TestHeadsOfThePublicKeysHaveShortNames(t *testing.T) {
	t.Parallel()

	for index, want := range []string{"sum.golang.org+c987407f", "sum.golang.org+033de0ae"} {
		if got := (&verifiedLog{key: PublicKeys()[index]}).name(); got != want {
			t.Errorf("name = %q, want %q", got, want)
		}
	}
}

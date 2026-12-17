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

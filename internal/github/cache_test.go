package github

import (
	"strconv"
	"testing"
)

func TestCacheForgetsWhatIsNotUsed(t *testing.T) {
	t.Parallel()

	cache := newConditionalCache()
	for range 2 {
		if _, found := cache.load("never stored"); found {
			t.Error("the cache invented an entry")
		}
	}
	cache.store("used", cachedResponse{etag: "1"})
	cache.store("unused", cachedResponse{etag: "1"})
	for round := range 3 {
		for index := range maxCachedResponses {
			cache.store(strconv.Itoa(round)+"-"+strconv.Itoa(index), cachedResponse{})
			if index%100 == 0 {
				if _, found := cache.load("used"); !found {
					t.Fatal("an entry in use was forgotten")
				}
			}
		}
	}
	if _, found := cache.load("unused"); found {
		t.Error("an unused entry is still there")
	}
	big := cachedResponse{body: make([]byte, maxCachedBody)}
	for index := range 3 * maxCachedTotal / maxCachedBody {
		cache.store("big"+strconv.Itoa(index), big)
	}
	cache.store("changed", big)
	cache.store("changed", cachedResponse{body: make([]byte, maxCachedBody+1)})
	if _, found := cache.load("changed"); found {
		t.Error("a response that grew too large is still there")
	}
	total := 0
	for _, entries := range []map[string]cachedResponse{cache.current, cache.older} {
		for _, entry := range entries {
			total += len(entry.body)
		}
	}
	if total > 2*maxCachedTotal {
		t.Errorf("the cache holds %d bytes", total)
	}
	if size := len(cache.current) + len(cache.older); size > 2*maxCachedResponses {
		t.Errorf("the cache holds %d entries", size)
	}
}

package github

import (
	"strconv"
	"testing"
)

func TestCacheForgetsWhatIsNotUsed(t *testing.T) {
	t.Parallel()

	cache := newConditionalCache()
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
	if size := len(cache.current) + len(cache.older); size > 2*maxCachedResponses {
		t.Errorf("the cache holds %d entries", size)
	}
}

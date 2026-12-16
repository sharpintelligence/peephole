package github

import "sync"

const (
	maxCachedResponses = 2000
	maxCachedBytes     = 1 << 20
)

type cachedResponse struct {
	etag string
	link string
	body []byte
}

type conditionalCache struct {
	mutex   sync.Mutex
	current map[string]cachedResponse
	older   map[string]cachedResponse
}

func newConditionalCache() *conditionalCache {
	return &conditionalCache{current: map[string]cachedResponse{}, older: map[string]cachedResponse{}}
}

func (c *conditionalCache) load(address string) (cachedResponse, bool) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if entry, found := c.current[address]; found {
		return entry, true
	}
	entry, found := c.older[address]
	if found {
		c.put(address, entry)
	}
	return entry, found
}

func (c *conditionalCache) store(address string, entry cachedResponse) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if len(entry.body) <= maxCachedBytes {
		c.put(address, entry)
	}
}

func (c *conditionalCache) put(address string, entry cachedResponse) {
	if len(c.current) >= maxCachedResponses {
		c.older, c.current = c.current, map[string]cachedResponse{}
	}
	c.current[address] = entry
}

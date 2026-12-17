package github

import "sync"

const (
	maxCachedResponses = 2000
	maxCachedBody      = 256 << 10
	maxCachedTotal     = 32 << 20
)

type cachedResponse struct {
	etag string
	link string
	body []byte
}

// conditionalCache keeps two generations of responses, each limited in number
// and size, and drops what neither of them used.
type conditionalCache struct {
	mutex   sync.Mutex
	current map[string]cachedResponse
	older   map[string]cachedResponse
	size    int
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
	if len(entry.body) > maxCachedBody {
		delete(c.current, address)
		delete(c.older, address)
		return
	}
	c.put(address, entry)
}

func (c *conditionalCache) put(address string, entry cachedResponse) {
	c.size -= len(c.current[address].body)
	if len(c.current) >= maxCachedResponses || c.size+len(entry.body) > maxCachedTotal {
		c.older, c.current, c.size = c.current, map[string]cachedResponse{}, 0
	}
	c.current[address] = entry
	c.size += len(entry.body)
}

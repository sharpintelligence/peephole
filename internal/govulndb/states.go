package govulndb

import (
	"context"
	"sync"
	"time"
)

// States remembers, by the address of a database, when it had last changed in
// the newest state that was used. NewestState returns the zero time if none
// was. SaveState never replaces a newer state and returns the newest, which is
// later than the given one if somebody else used a newer one in the meantime.
type States interface {
	NewestState(ctx context.Context, address string) (time.Time, error)
	SaveState(ctx context.Context, address string, modified time.Time) (time.Time, error)
}

// HeldStates keeps the states in memory only. The zero value is ready to use.
type HeldStates struct {
	mutex  sync.Mutex
	newest map[string]time.Time
}

// NewestState implements States.
func (h *HeldStates) NewestState(_ context.Context, address string) (time.Time, error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.newest[address], nil
}

// SaveState implements States.
func (h *HeldStates) SaveState(_ context.Context, address string, modified time.Time) (time.Time, error) {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	if h.newest == nil {
		h.newest = map[string]time.Time{}
	}
	if modified.After(h.newest[address]) {
		h.newest[address] = modified
	}
	return h.newest[address], nil
}

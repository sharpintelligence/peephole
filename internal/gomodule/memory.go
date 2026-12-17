package gomodule

import "sync"

// memory keeps answers that never change. When they need more than limit
// bytes it starts again.
type memory[Key comparable] struct {
	limit   int
	mutex   sync.Mutex
	size    int
	entries map[Key][]byte
}

func newMemory[Key comparable](limit int) *memory[Key] {
	return &memory[Key]{limit: limit, entries: map[Key][]byte{}}
}

func (m *memory[Key]) get(key Key) ([]byte, bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	content, found := m.entries[key]
	return content, found
}

func (m *memory[Key]) put(key Key, content []byte) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if m.size+len(content) > m.limit {
		clear(m.entries)
		m.size = 0
	}
	m.size += len(content) - len(m.entries[key])
	m.entries[key] = content
}

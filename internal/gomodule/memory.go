package gomodule

import "sync"

// memory keeps answers that never change. When it is full it starts again.
type memory[Key comparable, Value any] struct {
	limit   int
	mutex   sync.Mutex
	entries map[Key]Value
}

func newMemory[Key comparable, Value any](limit int) *memory[Key, Value] {
	return &memory[Key, Value]{limit: limit, entries: map[Key]Value{}}
}

func (m *memory[Key, Value]) get(key Key) (Value, bool) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	value, found := m.entries[key]
	return value, found
}

func (m *memory[Key, Value]) put(key Key, value Value) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	if len(m.entries) >= m.limit {
		clear(m.entries)
	}
	m.entries[key] = value
}

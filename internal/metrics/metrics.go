// Package metrics keeps counters and gauges and writes them in the Prometheus text format.
package metrics

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const contentType = "text/plain; version=0.0.4; charset=utf-8"

type kind string

const (
	counter kind = "counter"
	gauge   kind = "gauge"
)

// Metric describes one metric. Create it with NewCounter or NewGauge.
type Metric struct {
	name   string
	help   string
	kind   kind
	labels []string
	values map[string]float64
	owner  *Registry
}

// Registry holds metrics and serves them.
type Registry struct {
	mutex   sync.Mutex
	metrics []*Metric
}

// NewCounter registers a value that only grows.
func (r *Registry) NewCounter(name, help string, labels ...string) *Metric {
	return r.register(name, help, counter, labels)
}

// NewGauge registers a value that is set.
func (r *Registry) NewGauge(name, help string, labels ...string) *Metric {
	return r.register(name, help, gauge, labels)
}

func (r *Registry) register(name, help string, kind kind, labels []string) *Metric {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	metric := &Metric{name: name, help: help, kind: kind, labels: labels, values: map[string]float64{}, owner: r}
	r.metrics = append(r.metrics, metric)
	return metric
}

// Increment adds one. Values are given in the order of the metric's labels.
func (m *Metric) Increment(values ...string) {
	m.owner.mutex.Lock()
	defer m.owner.mutex.Unlock()
	m.values[m.series(values)]++
}

// Set replaces the value.
func (m *Metric) Set(value float64, values ...string) {
	m.owner.mutex.Lock()
	defer m.owner.mutex.Unlock()
	m.values[m.series(values)] = value
}

// Remove ends the series of a value, so that it is no longer exported.
func (m *Metric) Remove(values ...string) {
	m.owner.mutex.Lock()
	defer m.owner.mutex.Unlock()
	delete(m.values, m.series(values))
}

func (m *Metric) series(values []string) string {
	if len(m.labels) == 0 {
		return m.name
	}
	pairs := make([]string, len(m.labels))
	for index, label := range m.labels {
		pairs[index] = label + "=" + strconv.Quote(values[index])
	}
	return m.name + "{" + strings.Join(pairs, ",") + "}"
}

// ServeHTTP implements http.Handler.
func (r *Registry) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	var text bytes.Buffer
	r.mutex.Lock()
	for _, metric := range r.metrics {
		_, _ = fmt.Fprintf(&text, "# HELP %s %s\n# TYPE %s %s\n", metric.name, metric.help, metric.name, metric.kind)
		for _, series := range slices.Sorted(maps.Keys(metric.values)) {
			_, _ = fmt.Fprintf(&text, "%s %s\n", series, strconv.FormatFloat(metric.values[series], 'f', -1, 64))
		}
	}
	r.mutex.Unlock()
	writer.Header().Set("Content-Type", contentType)
	_, _ = writer.Write(text.Bytes())
}

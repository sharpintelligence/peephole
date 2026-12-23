// Package privatehttp gives each HTTP client its own connection pool, and
// gives plain HTTP to a cluster Service a transport that dials nothing else.
package privatehttp

import "net/http"

// NewTransport returns a transport with the settings of http.DefaultTransport
// (proxy, dial and handshake timeouts, HTTP/2) and a connection pool of its own,
// so that CloseIdleConnections on the default transport cannot cut a request
// that belongs to another client.
func NewTransport() *http.Transport {
	return http.DefaultTransport.(*http.Transport).Clone()
}

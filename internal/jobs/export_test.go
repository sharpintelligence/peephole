package jobs

import "net/http"

// NewTestClient returns a Client that reaches a server of a test.
func NewTestClient(address, tokenFile string) *Client {
	return newClient(address, tokenFile, http.DefaultTransport)
}

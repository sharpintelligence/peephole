package privatehttp_test

import (
	"net/http"
	"testing"

	"github.com/sharpintelligence/peephole/internal/privatehttp"
)

func TestTransportsDoNotShareAPool(t *testing.T) {
	t.Parallel()

	first, second := privatehttp.NewTransport(), privatehttp.NewTransport()
	if first == second || first == http.DefaultTransport {
		t.Error("a transport is shared")
	}
}

func TestTransportKeepsTheDefaultSettings(t *testing.T) {
	t.Parallel()

	defaults := http.DefaultTransport.(*http.Transport)
	own := privatehttp.NewTransport()
	if own.Proxy == nil || own.TLSHandshakeTimeout != defaults.TLSHandshakeTimeout || own.ForceAttemptHTTP2 != defaults.ForceAttemptHTTP2 || own.MaxIdleConns != defaults.MaxIdleConns {
		t.Errorf("settings differ from the default transport: %+v", own)
	}
}

package route

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

const testSecret = "test-secret"

func get(h http.Handler, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func restoreTunnelStatus(t *testing.T) {
	prev := tunnel.Status()
	t.Cleanup(func() {
		switch prev {
		case tunnel.Running:
			tunnel.OnRunning()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		default:
			tunnel.OnSuspend()
		}
	})
}

// A local client reads the body: "tunnel ..." means still loading.
func TestReadyFollowsTunnelStatus(t *testing.T) {
	restoreTunnelStatus(t)
	h := router(false, testSecret, "", Cors{})

	tunnel.OnSuspend()
	if code := get(h, "/readyz", "").Code; code != http.StatusUnauthorized {
		t.Fatalf("without the secret: %d, want 401", code)
	}
	rec := get(h, "/readyz", testSecret)
	if rec.Code != http.StatusServiceUnavailable || !strings.HasPrefix(rec.Body.String(), "tunnel ") {
		t.Fatalf("suspended: %d %q", rec.Code, rec.Body)
	}
	tunnel.OnRunning()
	if rec = get(h, "/readyz", testSecret); rec.Code != http.StatusOK {
		t.Fatalf("running: %d %q", rec.Code, rec.Body)
	}
}

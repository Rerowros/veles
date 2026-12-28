package gcballast

import (
	"os"
	"runtime"
	"testing"

	"github.com/metacubex/mihomo/constant/features"
)

// The ballast is for server nodes, Linux on amd64: clients on Windows, macOS and
// mobile and routers (P109) must not get it.
func TestBallastOnlyOnServers(t *testing.T) {
	want := runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && !features.CMFA && os.Getenv("GOGC") == "" && os.Getenv("GOMEMLIMIT") == ""
	if Active() != want {
		t.Fatalf("Active() = %t on %s/%s, want %t", Active(), runtime.GOOS, runtime.GOARCH, want)
	}
}

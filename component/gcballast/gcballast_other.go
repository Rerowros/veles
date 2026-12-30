//go:build !linux || !amd64 || android

// The ballast is for server nodes and lives in gcballast.go, built only for
// Linux on amd64. Clients (Windows, macOS, Android, iOS) and routers get no
// ballast; this file keeps the package (imported by main) present there.
package gcballast

// Active reports whether the ballast was allocated: never on this platform.
func Active() bool { return false }

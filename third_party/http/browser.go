package http

// Browser is whose HTTP/2 a Transport looks like (P89).
type Browser uint8

// The same values as in internal/httpcommon.
const (
	BrowserNone Browser = iota // that of Go
	BrowserChromium
	BrowserFirefox
	BrowserSafari
)

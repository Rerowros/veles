# HTTP
[![Go Reference](https://pkg.go.dev/badge/github.com/metacubex/http.svg)](https://pkg.go.dev/github.com/metacubex/http)

backport net/http for go1.20+

export `net/http` from:
https://github.com/golang/go/tree/a70addd3b31ccb685f48867e24c6c2b4dc364a11/src/net/http

special modify:
- add TLSConn interface and not depend on *tls.Conn type
    ```Go
    type TLSConn interface {
        net.Conn
        NetConn() net.Conn
        HandshakeContext(ctx context.Context) error
        ConnectionState() tls.ConnectionState
    }
    ```
- add CloseHttp2Connections interface to close all http2 underlay connections
    ```Go
    type CloseHttp2Connections interface {
        CloseHttp2Connections()
    }
    ```
- net/http: fix NewClientConn not fully respected the passed-in context | https://go-review.googlesource.com/c/go/+/775408
- net/http/internal/http2: support non-tls.Conn TLS conn in forceCloseConn | https://go-review.googlesource.com/c/go/+/775409
- net/http: fix Server's UnencryptedHTTP2 does not work TLS without ALPN | https://go-review.googlesource.com/c/go/+/775734
- net/http: fix Transport's UnencryptedHTTP2 does not work TLS without ALPN | https://go-review.googlesource.com/c/go/+/776240
- prevent HTTP/2 read loops from mistaking an underlying reader's StreamError for a stream error parsed on the current connection | https://github.com/golang/go/issues/80567

## Veles

A copy of `github.com/metacubex/http` v0.1.8 without tests. Changed for P89, the HTTP/2 client that looks
like a browser: `browser.go`, `h2_browser.go`, `internal/httpcommon/browser.go` are new; `h2_bundle.go`, `http.go` and
`internal/httpcommon/httpcommon.go` are edited (`git diff` against the commit that added the copy). The tests are in
`transport/xhttp/h2_look_veles_test.go`. The server side and requests without `HTTP2Config.Browser` work as before.

P112, HTTP/1.1 client: a request canceled at the moment its answer arrives does not close a connection that
`readLoop` has already given to the next request (`transport.go`, `requestAndChan.settled`). The test is
`transport/xhttp/h1_shared_cancel_veles_test.go`.

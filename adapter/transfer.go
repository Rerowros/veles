package adapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
)

const (
	TransferMaxBytes     int64 = 1 << 20
	TransferDefaultStall       = 3 * time.Second
	TransferMinStall           = 100 * time.Millisecond
)

var (
	ErrTransferStalled = errors.New("transfer stalled")
	ErrTransferStatus  = errors.New("unexpected HTTP status")
)

type TransferResult struct {
	Delay    uint16 `json:"delay"`
	Elapsed  int64  `json:"elapsed"`
	Bytes    int64  `json:"bytes"`
	Status   int    `json:"status"`
	Protocol string `json:"protocol"`
	// Stage of a failure: TransferStageDial or TransferStageRequest, empty before dialing.
	Stage string `json:"-"`
}

const (
	TransferStageDial    = "dial"    // the proxy itself did not connect
	TransferStageRequest = "request" // it did, the target gave no good answer through it
)

// ProxyTransfer performs a bounded GET through proxy. It deliberately does
// not update proxy health history; API callers use it as an ad-hoc probe.
func ProxyTransfer(ctx context.Context, proxy C.ProxyAdapter, target *url.URL, expected utils.IntRanges[uint16], minBytes, maxBytes int64, stall time.Duration) (TransferResult, error) {
	var out TransferResult
	reqCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	port := target.Port()
	if port == "" {
		port = "443"
	} else if portNum, err := strconv.ParseUint(port, 10, 64); err != nil || portNum < 1 || portNum > 65535 {
		return out, fmt.Errorf("transfer URL port must be 1-65535")
	}
	var metadata C.Metadata
	if err := metadata.SetRemoteAddress(net.JoinHostPort(target.Hostname(), port)); err != nil {
		return out, err
	}
	tlsConfig, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		return out, err
	}
	// Atomic: Do may return on a cancelled context while the dial is still going.
	var connected atomic.Bool
	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			m := metadata
			conn, err := proxy.DialContext(dialreport.Fresh(reqCtx), &m) // P73
			if err != nil {
				return nil, err
			}
			connected.Store(true)
			return conn, nil
		},
		TLSClientConfig:    tlsConfig,
		ForceAttemptHTTP2:  true,
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target.String(), nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Accept-Encoding", "identity")

	start := time.Now()
	out.Stage = TransferStageDial
	resp, err := client.Do(req)
	if connected.Load() {
		out.Stage = TransferStageRequest
	}
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	out.Delay = transferDelay(time.Since(start))
	out.Status, out.Protocol = resp.StatusCode, resp.Proto
	if expected != nil && !expected.Check(uint16(resp.StatusCode)) {
		return out, fmt.Errorf("%w: HTTP %d", ErrTransferStatus, resp.StatusCode)
	}

	if stall <= 0 {
		stall = TransferDefaultStall
	}
	watchdog := time.AfterFunc(stall, func() {
		cancel(ErrTransferStalled)
	})
	defer watchdog.Stop()
	buf := make([]byte, 32<<10)
	for out.Bytes < maxBytes {
		chunk := buf
		if rest := maxBytes - out.Bytes; rest < int64(len(chunk)) {
			chunk = chunk[:rest]
		}
		n, readErr := resp.Body.Read(chunk)
		if n > 0 {
			out.Bytes += int64(n)
			watchdog.Reset(stall)
		}
		if readErr == io.EOF {
			if out.Bytes < minBytes {
				return out, fmt.Errorf("body ended after %d bytes, min-bytes is %d", out.Bytes, minBytes)
			}
			break
		}
		if readErr != nil {
			if errors.Is(context.Cause(reqCtx), ErrTransferStalled) {
				return out, fmt.Errorf("%w after %d bytes: nothing arrived for %d ms", ErrTransferStalled, out.Bytes, stall.Milliseconds())
			}
			return out, fmt.Errorf("after %d bytes: %w", out.Bytes, readErr)
		}
	}
	out.Elapsed = transferElapsed(time.Since(start))
	return out, nil
}

func transferDelay(d time.Duration) uint16 {
	ms := d.Milliseconds()
	if ms < 1 {
		return 1
	}
	const maxDelay = int64(^uint16(0) - 1) // reserve 0xffff as dead/untested sentinel
	if ms > maxDelay {
		return uint16(maxDelay)
	}
	return uint16(ms)
}

func transferElapsed(d time.Duration) int64 {
	if ms := d.Milliseconds(); ms > 0 {
		return ms
	}
	return 1
}

// TransferStateKey isolates transfer history from HEAD checks and transfer
// tasks with different acceptance or timing parameters, using an opaque hash
// so signed URLs or credentials never leak into /proxies extra state.
func TransferStateKey(rawURL string, expected utils.IntRanges[uint16], minBytes int64, stall, timeout time.Duration) string {
	canonical := fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%d",
		rawURL, expected.String(), minBytes, stall.Milliseconds(), timeout.Milliseconds())
	sum := sha256.Sum256([]byte(canonical))
	return "transfer:" + hex.EncodeToString(sum[:12])
}

// RedactURLForLog strips userinfo, query parameters, and fragments from a URL
// before writing it to diagnostic logs.
func RedactURLForLog(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "<redacted-url>"
	}
	clean := url.URL{
		Scheme: parsed.Scheme,
		Host:   parsed.Host,
		Path:   parsed.Path,
	}
	return clean.String()
}

var (
	redactLocationQuotedPattern  = regexp.MustCompile(`(?i)Location header "(?:[^"\\]|\\.)*"`)
	redactParseQuotedPattern     = regexp.MustCompile(`parse "(?:[^"\\]|\\.)*"`)
	redactMalformedHeaderPattern = regexp.MustCompile(`(?i)malformed MIME header line: .*`)
	redactURLPattern             = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
)

// RedactErrorURLs unwraps nested *url.Error wrappers and strips embedded URLs
// or malformed Location header values before exposing probe failures in API
// responses or logs.
func RedactErrorURLs(err error) string {
	if err == nil {
		return ""
	}
	cur := err
	for {
		var requestErr *url.Error
		if !errors.As(cur, &requestErr) || requestErr.Err == nil {
			break
		}
		cur = requestErr.Err
	}
	msg := cur.Error()
	if strings.Contains(msg, "failed to parse Location header") {
		return "failed to parse redirect Location header"
	}
	msg = redactLocationQuotedPattern.ReplaceAllString(msg, `Location header "<redacted>"`)
	msg = redactParseQuotedPattern.ReplaceAllString(msg, `parse "<redacted>"`)
	msg = redactMalformedHeaderPattern.ReplaceAllString(msg, `malformed MIME header line: <redacted>`)
	msg = redactURLPattern.ReplaceAllString(msg, "<url>")
	return msg
}

// TransferTest performs a transfer probe and records its result exactly like
// URLTest, so url-test/fallback selection sees real alive and delay state.
func (p *Proxy) TransferTest(ctx context.Context, rawURL, stateKey string, expected utils.IntRanges[uint16], minBytes int64, stall time.Duration) (out TransferResult, probeErr error) {
	defer func() {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		reachable := probeErr == nil || errors.Is(probeErr, ErrTransferStatus)
		p.recordDelay(stateKey, out.Delay, reachable, probeErr == nil)
	}()

	target, err := url.Parse(rawURL)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" {
		return out, fmt.Errorf("transfer URL must be an absolute https URL")
	}
	out, probeErr = ProxyTransfer(ctx, p, target, expected, minBytes, minBytes, stall)
	return out, probeErr
}

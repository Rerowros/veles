package xhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/mihomo/common/httputils"
	"github.com/metacubex/mihomo/component/dialreport"
	"github.com/metacubex/mihomo/constant/features"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptrace"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

// ConnIdleTimeout defines the maximum time an idle TCP session can survive in the tunnel,
// so it should be consistent across HTTP versions and with other transports.
const ConnIdleTimeout = 300 * time.Second

// QuicgoH3KeepAlivePeriod consistent with quic-go
const QuicgoH3KeepAlivePeriod = 10 * time.Second

// ChromeH2KeepAlivePeriod consistent with chrome
const ChromeH2KeepAlivePeriod = 45 * time.Second

// FirefoxH2KeepAlivePeriod is network.http.http2.ping-threshold of Firefox
const FirefoxH2KeepAlivePeriod = 58 * time.Second

type DialRawFunc func(ctx context.Context) (net.Conn, error)
type WrapTLSFunc func(ctx context.Context, conn net.Conn, isH2 bool) (net.Conn, error)
type DialQUICFunc func(ctx context.Context, cfg *quic.Config) (*quic.Conn, error)

type TransportMaker func() http.RoundTripper

// PacketUpMaxInFlight is how many packet-up upload requests of one session may
// be in flight at the same time (P5).
//
// Upstream mihomo waits for the response of every upload request before it
// sends the next one, so upload speed is capped at sc-max-each-post-bytes per
// round trip, whatever the speed of the
// link. Xray pipelines the requests: a new one starts
// every sc-min-posts-interval-ms without waiting for the responses, and the
// server puts them back in order by seq, buffering up to sc-max-buffered-posts
// (default 30) of them.
//
// With the default interval of 30 ms, 8 requests in flight keep the pipeline
// full up to a round trip of 240 ms, and never come close to the server buffer
// of 30, even when the interval is 0.
const PacketUpMaxInFlight = 8

// packetUpMaxInFlightLimit keeps any configured value well below the default
// sc-max-buffered-posts (30) of Xray and mihomo servers.
const packetUpMaxInFlightLimit = 20

// packetUpRequestTimeout bounds one upload request. Without it a request that
// never answers holds its slot of the seq window forever, and Write blocks
// after the other slots fill.
const packetUpRequestTimeout = 120 * time.Second

// packetUpMaxUnacked bounds how many packet-up seqs of one session may be
// waiting for a response. The slot of seq N is reused by seq N+packetUpMaxUnacked,
// so the server never holds more than this many out-of-order segments, below its
// default sc-max-buffered-posts (30). It is response-gated on purpose: unlike the
// write slots (released at WroteRequest), this window bounds the reassembly
// buffer of the server.
const packetUpMaxUnacked = 24

// packetUpMaxWritingBytes bounds the upload bodies of one session that are being
// written at the same time (P52). HTTP/2 and HTTP/3 split the link
// between them, and the server passes a segment on only when its body is
// complete: 8 bodies of 1 MB on a 3 Mbit/s uplink deliver nothing for 21 s.
// Bodies of 64 KiB and less keep all PacketUpMaxInFlight slots, a body of more
// than 256 KiB is written alone, as Xray does.
const packetUpMaxWritingBytes = 512 << 10

func capPacketUpBodiesInFlight(postBytes, maxInFlight int) int {
	if postBytes <= 0 {
		return maxInFlight
	}
	n := packetUpMaxWritingBytes / postBytes
	if n < 1 {
		n = 1
	}
	if maxInFlight > n {
		return n
	}
	return maxInFlight
}

// packetUpMaxInFlight is used by new packet-up sessions.
var packetUpMaxInFlight atomic.Int32

func init() { packetUpMaxInFlight.Store(PacketUpMaxInFlight) }

// SetPacketUpMaxInFlightForTest changes how many upload requests new packet-up
// sessions keep in flight (1 is the sequential behaviour of upstream mihomo)
// and returns a function that restores the previous value. It is not a config
// option: it exists for tests and measurements only.
func SetPacketUpMaxInFlightForTest(n int) (restore func()) {
	prev := packetUpMaxInFlight.Swap(int32(n))
	return func() { packetUpMaxInFlight.Store(prev) }
}

type PacketUpWriter struct {
	ctx                  context.Context
	cancel               context.CancelCauseFunc
	cfg                  *Config
	scMaxEachPostBytes   int
	scMinPostsIntervalMs Range
	sessionID            string
	transport            http.RoundTripper
	writeMu              sync.Mutex
	writeCond            sync.Cond
	seq                  uint64
	lastSend             time.Time
	buf                  []byte
	bufRef               *[]byte // pooled backing array of buf
	poolBody             bool    // buf comes from the pool (not HTTP/1.1)
	timer                *time.Timer
	flushErr             error
	collect              bool // P110: while every request waits for an answer, writes go to buf
	held                 bool // buf waits for an answer, not for the timer
	closing              bool // the rest goes out even if send has to wait

	inFlight chan struct{}   // one token per request not yet written to the connection
	unacked  []chan struct{} // seq window: one slot per response not yet read
	uploads  sync.WaitGroup  // upload goroutines
}

func newPacketUpWriter(parent context.Context, cfg *Config, scMaxEachPostBytes int, scMinPostsIntervalMs Range,
	sessionID string, transport http.RoundTripper, maxInFlight int) *PacketUpWriter {
	return newPacketUpWriterWithWindow(parent, cfg, scMaxEachPostBytes, scMinPostsIntervalMs, sessionID, transport, maxInFlight, packetUpMaxUnacked)
}

func newPacketUpWriterWithWindow(parent context.Context, cfg *Config, scMaxEachPostBytes int, scMinPostsIntervalMs Range,
	sessionID string, transport http.RoundTripper, maxInFlight, maxUnacked int) *PacketUpWriter {
	if maxInFlight < 1 {
		maxInFlight = 1
	}
	if maxInFlight > packetUpMaxInFlightLimit {
		maxInFlight = packetUpMaxInFlightLimit
	}
	if maxUnacked < 1 {
		maxUnacked = 1
	}
	if maxUnacked > packetUpMaxUnacked {
		maxUnacked = packetUpMaxUnacked
	}
	ctx, cancel := context.WithCancelCause(parent)
	writer := &PacketUpWriter{
		ctx:                  ctx,
		cancel:               cancel,
		cfg:                  cfg,
		scMaxEachPostBytes:   scMaxEachPostBytes,
		scMinPostsIntervalMs: scMinPostsIntervalMs,
		sessionID:            sessionID,
		transport:            transport,
		poolBody:             packetUpPoolBody(transport),
		inFlight:             make(chan struct{}, maxInFlight),
		unacked:              make([]chan struct{}, maxUnacked),
	}
	for i := range writer.unacked {
		writer.unacked[i] = make(chan struct{}, 1)
	}
	writer.writeCond = sync.Cond{L: &writer.writeMu}
	return writer
}

// limitPosts lets at most n requests wait for an answer (P110). Meanwhile the
// data collects in one buffer: with a request per write, one at a time, 10 MB took a
// round trip for every 32 KB.
func (c *PacketUpWriter) limitPosts(n int) {
	if n <= 0 || n >= len(c.unacked) {
		return
	}
	c.collect = true
	c.unacked = c.unacked[:n]
	if n < cap(c.inFlight) {
		c.inFlight = make(chan struct{}, n)
	}
}

// answered runs when a request is over. It sends what has collected in the meantime.
func (c *PacketUpWriter) answered() {
	if !c.collect {
		return
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.held {
		return
	}
	c.held = false
	if c.ctx.Err() != nil {
		if c.flushErr == nil {
			c.flushErr = context.Cause(c.ctx)
		}
		c.writeCond.Broadcast()
		return
	}
	if wait := c.pauseLocked(); wait > 0 {
		c.timer = time.AfterFunc(wait, c.flush)
		return
	}
	c.flushTimerLocked()
}

// pauseLocked returns how long the next request has to wait for sc-min-posts-interval-ms.
func (c *PacketUpWriter) pauseLocked() time.Duration {
	if c.lastSend.IsZero() {
		return 0
	}
	return time.Duration(c.scMinPostsIntervalMs.Rand())*time.Millisecond - time.Since(c.lastSend)
}

func (c *PacketUpWriter) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.flushErr; err != nil {
		return 0, err
	}
	if c.ctx.Err() != nil { // an upload request failed or the writer is closed
		return 0, context.Cause(c.ctx)
	}

	data := bytes.NewBuffer(b)
	for data.Len() > 0 {
		sendNow := false
		if c.timer == nil && !c.held { // pace the requests, not the writes: Xray sends the first chunk at once
			wait := c.pauseLocked()
			if wait <= 0 {
				sendNow = true
			} else {
				c.timer = time.AfterFunc(wait, c.flush)
			}
		}

		c.appendBuf(data.Next(c.scMaxEachPostBytes - len(c.buf))) // let buffer fill up to scMaxEachPostBytes

		if sendNow {
			c.flushLocked()
			if err := c.flushErr; err != nil {
				return 0, err
			}
			if c.ctx.Err() != nil {
				return 0, context.Cause(c.ctx)
			}
		} else if len(c.buf) >= c.scMaxEachPostBytes { // too much data in buffer, wait the flush complete
			c.writeCond.Wait()
			if err := c.flushErr; err != nil {
				return 0, err
			}
		}
	}
	return len(b), nil
}

func (c *PacketUpWriter) flush() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.flushTimerLocked()
}

// flushAndClose sends the buffered data and refuses later writes. Without the
// refusal a Write that runs while Close waits for the uploads starts a new one,
// and sync.WaitGroup panics (Add concurrent with Wait), which kills the core.
func (c *PacketUpWriter) flushAndClose() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.closing = true
	c.flushTimerLocked()
	if c.flushErr == nil {
		c.flushErr = net.ErrClosed
	}
}


func (c *PacketUpWriter) flushTimerLocked() {
	defer c.writeCond.Broadcast() // wake up the waited Write() call

	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}

	c.flushLocked()
}

// flushLocked sends the buffered data. The caller holds writeMu.
func (c *PacketUpWriter) flushLocked() {
	if c.flushErr != nil {
		return
	}

	if len(c.buf) == 0 {
		return
	}
	if c.collect && !c.closing && len(c.unacked[int(c.seq%uint64(len(c.unacked)))]) > 0 {
		c.held = true // answered goes on
		return
	}
	data, ref := c.buf, c.bufRef
	c.buf, c.bufRef = nil, nil // send owns data now
	c.lastSend = time.Now()
	if err := c.send(data, ref); err != nil {
		c.flushErr = err
		return
	}
}

// send starts an upload request for b without waiting for its response. It
// blocks while maxInFlight requests are not yet written to the connection
// (WroteRequest) and while all slots of the seq window are waiting for a
// response, which blocks Write. The window bounds the reassembly buffer of the
// server; the write slots bound the memory held before the wire.
// send owns b and its pooled buffer ref.
func (c *PacketUpWriter) send(b []byte, ref *[]byte) error {
	seq := c.seq
	c.seq++

	// The slot of seq N is reused by seq N+len(unacked): the server sees at most
	// len(unacked) unanswered segments.
	slot := c.unacked[int(seq%uint64(len(c.unacked)))]
	select {
	case slot <- struct{}{}:
	case <-c.ctx.Done():
		putPacketUpBuf(ref)
		return context.Cause(c.ctx)
	}

	select {
	case c.inFlight <- struct{}{}:
	case <-c.ctx.Done():
		<-slot
		putPacketUpBuf(ref)
		return context.Cause(c.ctx)
	}

	req, err := c.newRequest(b, strconv.FormatUint(seq, 10))
	if err != nil {
		<-c.inFlight
		<-slot
		putPacketUpBuf(ref) // the request is dropped unsent
		return err
	}
	if req.Body == nil {
		// header or cookie placement: the data is already encoded
		putPacketUpBuf(ref)
	} else if ref != nil {
		// The transport reads the body after send returns, possibly in
		// another goroutine: the body gives the buffer back on Close.
		req.Body = newPacketUpBody(b, ref)
	}

	// The write slot is freed once the request has left for the wire, not when
	// the server answers: the answer is paced by the server's interval, not by
	// the round trip. The seq slot stays until the response is read, so the
	// server buffer is not overrun.
	var writeOnce sync.Once
	written := func() { writeOnce.Do(func() { <-c.inFlight }) }
	reqCtx, reqCancel := context.WithTimeout(req.Context(), packetUpRequestTimeout)
	req = req.WithContext(httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { written() },
	}))

	// Requests may reach the server slightly out of order, like Xray's; the
	// server puts them back in order by seq.
	c.uploads.Add(1)
	go c.upload(req, slot, written, reqCancel)
	return nil
}

func (c *PacketUpWriter) upload(req *http.Request, slot chan struct{}, written func(), cancel context.CancelFunc) {
	defer c.uploads.Done()
	defer cancel()
	defer written() // a request that failed before WroteRequest still frees the write slot
	defer func() {
		<-slot
		written() // answered may need the write slot of this request
		c.answered()
	}()

	if err := c.roundTrip(req); err != nil {
		// Any failed request breaks the stream: abort the other requests of
		// this session and fail the next Write, like a failed request did
		// before the requests were sent in parallel.
		c.cancel(err)
	}
}

func (c *PacketUpWriter) newRequest(b []byte, seqStr string) (*http.Request, error) {
	u := url.URL{
		Scheme: "https",
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}

	req, err := http.NewRequestWithContext(c.ctx, c.cfg.GetNormalizedUplinkHTTPMethod(), u.String(), nil)
	if err != nil {
		return nil, err
	}

	if err := c.cfg.FillPacketRequest(req, c.sessionID, seqStr, b); err != nil {
		return nil, err
	}
	req.Host = c.cfg.Host
	return req, nil
}

func (c *PacketUpWriter) roundTrip(req *http.Request) error {
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("xhttp packet-up bad status: %s", resp.Status)
	}
	return nil
}

func (c *PacketUpWriter) Close() error {
	ch := make(chan struct{})
	go func() { // flush in the background
		defer close(ch)
		c.flushAndClose()
		c.uploads.Wait() // let the requests in flight deliver the tail of the stream
	}()
	select {
	case <-ch:
	case <-time.After(time.Second):
	}
	c.cancel(net.ErrClosed)
	select { // requests in flight stop once their context is canceled
	case <-ch:
	case <-time.After(time.Second):
	}
	httputils.CloseTransport(c.transport)
	return nil
}

func NewTransport(dialRaw DialRawFunc, wrapTLS WrapTLSFunc, dialQUIC DialQUICFunc, alpn []string, keepAlivePeriod time.Duration, h2MaxReceiveBufferPerStream int, looks ...Look) http.RoundTripper {
	if len(alpn) == 1 && alpn[0] == "h3" { // `alpn: [h3]` means using h3 mode
		if keepAlivePeriod == 0 {
			keepAlivePeriod = QuicgoH3KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		quicCfg := &quic.Config{
			MaxIncomingStreams: -1, // don't allow the server to create bidirectional streams
			KeepAlivePeriod:    keepAlivePeriod,
			MaxIdleTimeout:     ConnIdleTimeout,
		}
		capH3QUICConfig(quicCfg)
		return &http3.Transport{
			QUICConfig: quicCfg,
			Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return dialQUIC(ctx, cfg)
			},
		}
	}
	if len(alpn) == 1 && alpn[0] == "http/1.1" { // `alpn: [http/1.1]` means using http/1.1 mode
		dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialRaw(ctx)
			if err != nil {
				return nil, err
			}
			wrapped, err := wrapTLS(ctx, raw, false)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return wrapped, nil
		}
		maxIdle := PacketUpMaxInFlight
		if features.WithLowMemory {
			maxIdle = lowMemoryPacketUpMaxInFlight
		}
		return &http.Transport{
			DialContext:     dialContext,
			DialTLSContext:  dialContext,
			IdleConnTimeout: ConnIdleTimeout,
			// packet-up keeps up to maxIdle requests (one
			// connection each) in flight; keep them for the next requests
			MaxIdleConnsPerHost: maxIdle,
			ForceAttemptHTTP2:   false, // only http/1.1
		}
	}
	look := firstLook(looks) // P89
	if keepAlivePeriod == 0 {
		keepAlivePeriod = look.keepAlivePeriod()
	}
	if keepAlivePeriod < 0 {
		keepAlivePeriod = 0
	}
	// use h2c mode to disallow the net/http fallback to http1.1
	//
	// Note that this usage is only applicable to our own net/http fork.
	// The standard library also needs to mask the tls.Conn type for the conn returned by DialTLSContext,
	// see: https://github.com/golang/go/issues/79293#issuecomment-4426393534
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	window := h2StreamWindow(features.WithLowMemory, h2MaxReceiveBufferPerStream)
	tuned := h2MaxReceiveBufferPerStream == 0 // P69
	plan, announced := look.plan(defaultH2WindowPlan)
	if tuned {
		window = int(plan.max)
	}
	return &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialRaw(ctx)
			if err != nil {
				return nil, err
			}
			wrapped, err := wrapTLS(ctx, raw, true)
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			conn := newReleasedConn(wrapped)
			if tuned {
				return &h2Conn{releasedConn: conn, tuner: newBrowserH2Tuner(plan, announced)}, nil
			}
			return conn, nil
		},
		IdleConnTimeout: ConnIdleTimeout,
		// P25: strictly 1 physical TCP/TLS conn per H2 slot during cold-start bursts
		MaxConnsPerHost: 1,
		Protocols:       protocols,
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream: window,
			SendPingTimeout:           keepAlivePeriod,
			Browser:                   look.Browser,
			MaxDataFrame:              look.maxDataFrame(),
			StreamWindowAnnounced:     tuned,
		},
	}
}

type Client struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	mode                  string
	cfg                   *Config
	scMaxEachPostBytes    Range
	scMinPostsIntervalMs  Range
	scMaxConcurrentPosts  Range
	generateSessionID     func() string
	makeTransport         TransportMaker
	makeDownloadTransport TransportMaker
	uploadManager         *ReuseManager
	downloadManager       *ReuseManager
}

func NewClient(cfg *Config, makeTransport TransportMaker, makeDownloadTransport TransportMaker, hasReality bool) (*Client, error) {
	mode := cfg.EffectiveMode(hasReality)
	switch mode {
	case "stream-one", "stream-up", "packet-up":
	default:
		return nil, fmt.Errorf("xhttp mode %s is not implemented yet", mode)
	}
	scMaxEachPostBytes, err := cfg.GetNormalizedScMaxEachPostBytes()
	if err != nil {
		return nil, err
	}
	scMinPostsIntervalMs, err := cfg.GetNormalizedScMinPostsIntervalMs()
	if err != nil {
		return nil, err
	}
	scMaxConcurrentPosts, err := cfg.GetNormalizedScMaxConcurrentPosts()
	if err != nil {
		return nil, err
	}
	generateSessionID, err := cfg.GetGenerateSessionID()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())

	client := &Client{
		mode:                  mode,
		cfg:                   cfg,
		scMaxEachPostBytes:    scMaxEachPostBytes,
		scMinPostsIntervalMs:  scMinPostsIntervalMs,
		scMaxConcurrentPosts:  scMaxConcurrentPosts,
		generateSessionID:     generateSessionID,
		makeTransport:         makeTransport,
		makeDownloadTransport: makeDownloadTransport,
		ctx:                   ctx,
		cancel:                cancel,
	}
	if cfg.ReuseConfig != nil {
		client.uploadManager, err = NewReuseManager(cfg.ReuseConfig, makeTransport)
		if err != nil {
			return nil, err
		}
		client.makeTransport = client.uploadManager.GetTransport
		if cfg.DownloadConfig != nil {
			if makeDownloadTransport == nil {
				return nil, fmt.Errorf("xhttp: download manager requires download transport maker")
			}
			client.downloadManager, err = NewReuseManager(cfg.DownloadConfig.ReuseConfig, makeDownloadTransport)
			if err != nil {
				return nil, err
			}
			client.makeDownloadTransport = client.downloadManager.GetTransport
		}
	} else {
		client.uploadManager, client.makeTransport = defaultReuse(makeTransport)
		if makeDownloadTransport != nil {
			client.downloadManager, client.makeDownloadTransport = defaultReuse(makeDownloadTransport)
		}
	}
	return client, nil
}

func (c *Client) Close() error {
	c.cancel()
	var errs []error
	if c.uploadManager != nil {
		err := c.uploadManager.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}
	if c.downloadManager != nil {
		err := c.downloadManager.Close()
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Client) Dial(ctx context.Context) (net.Conn, error) {
	switch c.mode {
	case "stream-one":
		return c.DialStreamOne(ctx)
	case "stream-up":
		return c.DialStreamUp(ctx)
	case "packet-up":
		return c.DialPacketUp(ctx)
	default:
		return nil, fmt.Errorf("xhttp mode %s is not implemented yet", c.mode)
	}
}

// onlyRoundTripper is a wrapper that prevents the underlying transport from being closed.
type onlyRoundTripper struct {
	http.RoundTripper
}

func (c *Client) getTransport(ctx context.Context) (uploadTransport http.RoundTripper, downloadTransport http.RoundTripper, err error) {
	fresh := dialreport.WantsFresh(ctx) // P73
	if fresh && c.uploadManager != nil {
		uploadTransport = c.uploadManager.freshTransport()
	} else {
		uploadTransport = c.makeTransport()
	}
	downloadTransport = onlyRoundTripper{uploadTransport}
	if c.makeDownloadTransport != nil {
		if fresh && c.downloadManager != nil {
			downloadTransport = c.downloadManager.freshTransport()
		} else {
			downloadTransport = c.makeDownloadTransport()
		}
	}
	return
}

func (c *Client) DialStreamOne(ctx context.Context) (net.Conn, error) {
	transport, _, err := c.getTransport(ctx)
	if err != nil {
		return nil, err
	}

	requestURL := url.URL{
		Scheme: "https",
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}
	pr, pw := httputils.NewUploadPipe()

	conn := &Conn{writer: pw}

	// Use gotConn to detect when TCP connection is established, so we can
	// return the conn immediately without waiting for the HTTP response.
	// This breaks the deadlock where CDN buffers response headers until the
	// server sends body data, but the server waits for our request body,
	// which can't be sent because we haven't returned the conn yet.
	gotConn := make(chan bool, 1)
	report := dialreport.From(ctx) // P73

	reqCtx, reqCancel := context.WithCancel(dialreport.KeepBudget(c.ctx, ctx)) // reqCtx must alive during conn not closed
	stop := contextutils.AfterFunc(ctx, reqCancel) // temporarily connect ctx with reqCtx when dialing
	defer stop()                                   // disconnect ctx with reqCtx after dialing

	streamCtx := httputils.NewAddrContext(&conn.NetAddr, httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				report.Reused()
			}
			select {
			case gotConn <- true:
			default: // GotConn maybe called multiple times, ignore the second and later calls
			}
		},
	}))

	req, err := http.NewRequestWithContext(streamCtx, c.cfg.GetNormalizedUplinkHTTPMethod(), requestURL.String(), pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(transport)
		reqCancel()
		return nil, err
	}
	req.Host = c.cfg.Host

	if err = c.cfg.FillStreamRequest(req, ""); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(transport)
		reqCancel()
		return nil, err
	}

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := transport.RoundTrip(req)
		if err != nil {
			report.Done(false)
			wrc.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			report.Done(false)
			err = fmt.Errorf("xhttp stream-one bad status: %s", resp.Status)
			_ = pr.CloseWithError(err)
			wrc.CloseWithError(err)
			return
		}
		report.Done(true)
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		// RoundTrip failed before TCP connected (e.g. DNS failure)
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(transport)
		reqCancel()
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		return nil, err
	}

	conn.reader = wrc
	conn.onBusyClose = func() { abandonBusy(transport) }
	conn.onClose = func() {
		report.Done(false)
		httputils.CloseTransport(transport)
		reqCancel()
	}

	return conn, nil
}

func (c *Client) DialStreamUp(ctx context.Context) (net.Conn, error) {
	uploadTransport, downloadTransport, err := c.getTransport(ctx)
	if err != nil {
		return nil, err
	}

	downloadCfg := c.cfg
	if ds := c.cfg.DownloadConfig; ds != nil {
		downloadCfg = ds
	}

	streamURL := url.URL{
		Scheme: "https",
		Host:   c.cfg.Host,
		Path:   c.cfg.NormalizedPath(),
	}

	downloadURL := url.URL{
		Scheme: "https",
		Host:   downloadCfg.Host,
		Path:   downloadCfg.NormalizedPath(),
	}
	pr, pw := httputils.NewUploadPipe()

	conn := &Conn{writer: pw}

	sessionID := c.generateSessionID()

	// Async download: avoid blocking on CDN response header buffering
	gotConn := make(chan bool, 1)
	report := dialreport.From(ctx) // P73

	reqCtx, reqCancel := context.WithCancel(dialreport.KeepBudget(c.ctx, ctx)) // reqCtx must alive during conn not closed
	stop := contextutils.AfterFunc(ctx, reqCancel) // temporarily connect ctx with reqCtx when dialing
	defer stop()                                   // disconnect ctx with reqCtx after dialing

	downloadCtx := httputils.NewAddrContext(&conn.NetAddr, httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				report.Reused()
			}
			select {
			case gotConn <- true:
			default: // GotConn maybe called multiple times, ignore the second and later calls
			}
		},
	}))

	downloadReq, err := http.NewRequestWithContext(
		downloadCtx,
		http.MethodGet,
		downloadURL.String(),
		nil,
	)
	if err != nil {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		return nil, err
	}

	if err := downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		return nil, err
	}
	downloadReq.Host = downloadCfg.Host

	uploadReq, err := http.NewRequestWithContext(
		context.WithValue(reqCtx, noAnswerKey{}, true),
		c.cfg.GetNormalizedUplinkHTTPMethod(),
		streamURL.String(),
		pr,
	)
	if err != nil {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		return nil, err
	}

	if err = c.cfg.FillStreamRequest(uploadReq, sessionID); err != nil {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		return nil, err
	}
	uploadReq.Host = c.cfg.Host

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := downloadTransport.RoundTrip(downloadReq)
		if err != nil {
			report.Done(false)
			wrc.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			report.Done(false)
			wrc.CloseWithError(fmt.Errorf("xhttp stream-up download bad status: %s", resp.Status))
			return
		}
		report.Done(true)
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		_ = pr.Close()
		_ = pw.Close()
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		return nil, err
	}

	// Start upload after download TCP is connected, so the server has likely
	// already processed the GET and created the session. This preserves the
	// original ordering (download before upload) while still being async.
	go func() {
		resp, err := uploadTransport.RoundTrip(uploadReq)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = pw.CloseWithError(fmt.Errorf("xhttp stream-up upload bad status: %s", resp.Status))
		}
	}()

	conn.reader = wrc
	conn.onBusyClose = func() { abandonBusy(downloadTransport) }
	conn.onClose = func() {
		report.Done(false)
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
	}

	return conn, nil
}

func (c *Client) DialPacketUp(ctx context.Context) (net.Conn, error) {
	uploadTransport, downloadTransport, err := c.getTransport(ctx)
	if err != nil {
		return nil, err
	}

	downloadCfg := c.cfg
	if ds := c.cfg.DownloadConfig; ds != nil {
		downloadCfg = ds
	}
	sessionID := c.generateSessionID()

	downloadURL := url.URL{
		Scheme: "https",
		Host:   downloadCfg.Host,
		Path:   downloadCfg.NormalizedPath(),
	}

	postBytes, maxInFlight, maxUnacked := packetUpLimits(c.scMaxEachPostBytes.Rand(), int(packetUpMaxInFlight.Load()))
	// The writer is created once the download has connected: its cancel
	// context hangs on c.ctx, and an early return would leave it there until
	// Client.Close.
	conn := &Conn{}

	// Async download: avoid blocking on CDN response header buffering
	gotConn := make(chan bool, 1)
	report := dialreport.From(ctx) // P73

	reqCtx, reqCancel := context.WithCancel(dialreport.KeepBudget(c.ctx, ctx)) // reqCtx must alive during conn not closed
	stop := contextutils.AfterFunc(ctx, reqCancel) // temporarily connect ctx with reqCtx when dialing
	defer stop()                                   // disconnect ctx with reqCtx after dialing

	downloadCtx := httputils.NewAddrContext(&conn.NetAddr, httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Reused {
				report.Reused()
			}
			select {
			case gotConn <- true:
			default: // GotConn maybe called multiple times, ignore the second and later calls
			}
		},
	}))

	downloadReq, err := http.NewRequestWithContext(
		downloadCtx,
		http.MethodGet,
		downloadURL.String(),
		nil,
	)
	if err != nil {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		return nil, err
	}
	if err = downloadCfg.FillDownloadRequest(downloadReq, sessionID); err != nil {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		return nil, err
	}
	downloadReq.Host = downloadCfg.Host

	wrc := NewWaitReadCloser()

	go func() {
		resp, err := downloadTransport.RoundTrip(downloadReq)
		if err != nil {
			report.Done(false)
			wrc.CloseWithError(err)
			close(gotConn)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			report.Done(false)
			wrc.CloseWithError(fmt.Errorf("xhttp packet-up download bad status: %s", resp.Status))
			return
		}
		report.Done(true)
		wrc.Set(resp.Body)
	}()

	if !<-gotConn {
		httputils.CloseTransport(uploadTransport)
		httputils.CloseTransport(downloadTransport)
		reqCancel()
		var buf [0]byte
		_, err = wrc.Read(buf[:])
		return nil, err
	}

	conn.writer = newPacketUpWriterWithWindow(c.ctx, c.cfg, postBytes, c.scMinPostsIntervalMs,
		sessionID, uploadTransport, maxInFlight, maxUnacked)
	conn.writer.(*PacketUpWriter).limitPosts(c.scMaxConcurrentPosts.Rand())
	conn.reader = wrc
	conn.onGiveUp = func() {
		giveUp(uploadTransport)
		giveUp(downloadTransport)
	}
	conn.onBusyClose = func() { abandonBusy(downloadTransport) }
	conn.onClose = func() {
		report.Done(false)
		// uploadTransport already closed by writer
		httputils.CloseTransport(downloadTransport)
		reqCancel()
	}

	return conn, nil
}

// WaitReadCloser is an io.ReadCloser that blocks on Read() until the underlying
// ReadCloser is provided via Set(). This enables returning a reader immediately
// while the actual HTTP response body is obtained asynchronously in a goroutine,
// breaking the synchronous RoundTrip deadlock with CDN header buffering.
type WaitReadCloser struct {
	wait chan struct{}
	once sync.Once
	rc   io.ReadCloser
	err  error
}

func NewWaitReadCloser() *WaitReadCloser {
	return &WaitReadCloser{wait: make(chan struct{})}
}

// Set provides the underlying ReadCloser and unblocks any pending Read calls.
// Must be called at most once. If Close was already called, rc is closed to
// prevent leaks.
func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.setup(rc, nil)
}

// CloseWithError records an error and unblocks any pending Read calls.
func (w *WaitReadCloser) CloseWithError(err error) {
	w.setup(nil, err)
}

// setup sets the underlying ReadCloser and error.
func (w *WaitReadCloser) setup(rc io.ReadCloser, err error) {
	w.once.Do(func() {
		w.rc = rc
		w.err = err
		close(w.wait)
	})
	if w.err != nil && rc != nil {
		_ = rc.Close()
	}
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	<-w.wait
	if w.rc == nil {
		return 0, w.err
	}
	return w.rc.Read(b)
}

func (w *WaitReadCloser) Close() error {
	w.setup(nil, net.ErrClosed)
	<-w.wait
	if w.rc != nil {
		return w.rc.Close()
	}
	return nil
}

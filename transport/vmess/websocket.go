package vmess

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialreport"
	"github.com/metacubex/mihomo/component/ech"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/metacubex/http"
	"github.com/metacubex/randv2"
	"github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
)

// maxFrameHeaderLen is a frame header with a 64-bit length and a mask key.
const maxFrameHeaderLen = 14

// closeFrame is the whole close frame, for a single write (P80). A client
// sends it without a status code, as a page calling close() does.
func closeFrame(state ws.State) []byte {
	if state.ClientSide() {
		return ws.MustCompileFrame(ws.MaskFrame(ws.NewCloseFrame(nil)))
	}
	return ws.MustCompileFrame(ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusNormalClosure, "")))
}

type websocketConn struct {
	net.Conn
	state          ws.State
	reader         *wsutil.Reader
	controlHandler wsutil.FrameHandlerFunc
	writeMu        sync.Mutex

	rawWriter N.ExtendedWriter
}

type websocketWithEarlyDataConn struct {
	conn      N.ExtendedConn
	underlay  net.Conn
	dialMu    sync.Mutex
	dialed    chan struct{}
	earlyDone chan struct{}
	aborted   atomic.Bool
	cancel    context.CancelFunc
	ctx       context.Context
	config    *WebsocketConfig
}

type WebsocketConfig struct {
	Host                     string
	Port                     string
	Path                     string
	Headers                  http.Header
	TLS                      bool
	TLSConfig                *tls.Config
	ECHConfig                *ech.Config
	MaxEarlyData             int
	EarlyDataHeaderName      string
	ClientFingerprint        string
	V2rayHttpUpgrade         bool
	V2rayHttpUpgradeFastOpen bool
	SessionCache             *tlsC.SessionCache // P83: nil means no resumption
}

// Read implements net.Conn.Read()
// modify from gobwas/ws/wsutil.readData
func (wsc *websocketConn) Read(b []byte) (n int, err error) {
	defer func() { // avoid gobwas/ws pbytes.GetLen panic
		if value := recover(); value != nil {
			err = fmt.Errorf("websocket error: %s", value)
		}
	}()
	var header ws.Header
	for {
		n, err = wsc.reader.Read(b)
		// in gobwas/ws: "The error is io.EOF only if all of message bytes were read."
		// but maybe next frame still have data, so drop it
		if errors.Is(err, io.EOF) {
			err = nil
		}
		if !errors.Is(err, wsutil.ErrNoFrameAdvance) {
			return
		}
		header, err = wsc.reader.NextFrame()
		if err != nil {
			return
		}
		if header.OpCode.IsControl() {
			err = wsc.controlHandler(header, wsc.reader)
			if err != nil {
				return
			}
			continue
		}
		if header.OpCode&(ws.OpBinary|ws.OpText) == 0 {
			err = wsc.reader.Discard()
			if err != nil {
				return
			}
			continue
		}
	}
}

// Write implements io.Writer.
func (wsc *websocketConn) Write(b []byte) (n int, err error) {
	// P80: wsutil.WriteMessage writes the frame header and the payload apart,
	// which over TLS is a separate 25-byte record before every frame. Chrome
	// sends a frame in one piece.
	buffer := buf.NewSize(maxFrameHeaderLen + len(b))
	buffer.Resize(maxFrameHeaderLen, 0)
	if _, err = buffer.Write(b); err != nil {
		buffer.Release()
		return
	}
	if err = wsc.WriteBuffer(buffer); err != nil {
		return
	}
	n = len(b)
	return
}

func (wsc *websocketConn) WriteBuffer(buffer *buf.Buffer) error {
	var payloadBitLength int
	dataLen := buffer.Len()
	data := buffer.Bytes()
	if dataLen < 126 {
		payloadBitLength = 1
	} else if dataLen < 65536 {
		payloadBitLength = 3
	} else {
		payloadBitLength = 9
	}

	var headerLen int
	headerLen += 1 // FIN / RSV / OPCODE
	headerLen += payloadBitLength
	if wsc.state.ClientSide() {
		headerLen += 4 // MASK KEY
	}

	header := buffer.ExtendHeader(headerLen)
	header[0] = byte(ws.OpBinary) | 0x80
	if wsc.state.ClientSide() {
		header[1] = 1 << 7
	} else {
		header[1] = 0
	}

	if dataLen < 126 {
		header[1] |= byte(dataLen)
	} else if dataLen < 65536 {
		header[1] |= 126
		binary.BigEndian.PutUint16(header[2:], uint16(dataLen))
	} else {
		header[1] |= 127
		binary.BigEndian.PutUint64(header[2:], uint64(dataLen))
	}

	if wsc.state.ClientSide() {
		maskKey := randv2.Uint32()
		binary.LittleEndian.PutUint32(header[1+payloadBitLength:], maskKey)
		N.MaskWebSocket(maskKey, data)
	}

	wsc.writeMu.Lock()
	err := wsc.rawWriter.WriteBuffer(buffer)
	wsc.writeMu.Unlock()
	return err
}

func (wsc *websocketConn) FrontHeadroom() int {
	return maxFrameHeaderLen
}

func (wsc *websocketConn) Upstream() any {
	return wsc.Conn
}

func (wsc *websocketConn) Close() error {
	// Only send an OpClose frame when no writer currently holds writeMu;
	// if a writer is blocked on a stalled socket, close the underlying conn
	// immediately so Close never deadlocks and never interleaves a frame.
	if wsc.writeMu.TryLock() {
		_ = wsc.Conn.SetWriteDeadline(time.Now().Add(time.Second * 5))
		_, _ = wsc.Conn.Write(closeFrame(wsc.state))
		wsc.writeMu.Unlock()
	}
	_ = wsc.Conn.Close()
	return nil
}

// CloseWrite keeps a client from ending the TLS under the WebSocket (patch
// P86): the relay found CloseWrite of the TLS connection through Upstream, the
// server took the end of TLS for a broken WebSocket and dropped the answer.
func (wsc *websocketConn) CloseWrite() error {
	if wsc.state.ServerSide() {
		return network.CloseWrite(wsc.Conn)
	}
	return N.ErrNoHalfClose
}

// CloseWrite is the same for the client that dials with the first bytes.
func (wsedc *websocketWithEarlyDataConn) CloseWrite() error { return N.ErrNoHalfClose }

func (wsedc *websocketWithEarlyDataConn) dialLocked(earlyData []byte) (int, error) {
	base64DataBuf := &bytes.Buffer{}
	base64EarlyDataEncoder := base64.NewEncoder(base64.RawURLEncoding, base64DataBuf)

	earlyDataBuf := bytes.NewBuffer(earlyData)
	prefixLen := len(earlyData)
	if wsedc.config.MaxEarlyData < prefixLen {
		prefixLen = wsedc.config.MaxEarlyData
	}
	if _, err := base64EarlyDataEncoder.Write(earlyDataBuf.Next(wsedc.config.MaxEarlyData)); err != nil {
		return 0, fmt.Errorf("failed to encode early data: %w", err)
	}

	if err := base64EarlyDataEncoder.Close(); err != nil {
		return 0, fmt.Errorf("failed to encode early data tail: %w", err)
	}

	conn, err := streamWebsocketConn(wsedc.ctx, wsedc.underlay, wsedc.config, base64DataBuf)
	if err != nil {
		_ = wsedc.Close()
		if conn != nil {
			// Upgrade succeeded (101 received carrying early-data prefix) before ctx cancellation overwrote err.
			return prefixLen, fmt.Errorf("failed to dial WebSocket: %w", err)
		}
		return 0, fmt.Errorf("failed to dial WebSocket: %w", err)
	}

	ec := N.NewExtendedConn(conn)
	if wsedc.ctx.Err() != nil {
		_ = wsedc.underlay.Close()
		return prefixLen, io.ErrClosedPipe
	}

	// Publish dialed immediately after upgrade so concurrent Read() can drain server responses
	// while we finish writing any early-data tail under dialMu.
	wsedc.conn = ec
	close(wsedc.dialed)

	written := prefixLen
	if earlyDataBuf.Len() != 0 {
		n, writeErr := ec.Write(earlyDataBuf.Bytes())
		written += n
		if writeErr != nil {
			wsedc.aborted.Store(true)
			wsedc.cancel()
			// Close underlay directly without sending a WS OpClose frame:
			// a partial binary frame may already be on the wire, and wsc.Close()
			// would reset the write deadline (+5s) and append OpClose bytes into it.
			_ = wsedc.underlay.Close()
			return written, writeErr
		}
	}
	if wsedc.earlyDone != nil {
		close(wsedc.earlyDone)
	}
	return written, nil
}

func (wsedc *websocketWithEarlyDataConn) Write(b []byte) (int, error) {
	if wsedc.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	if wsedc.earlyDone != nil {
		select {
		case <-wsedc.ctx.Done():
			return 0, io.ErrClosedPipe
		case <-wsedc.earlyDone:
			return wsedc.conn.Write(b)
		default:
		}
	} else {
		select {
		case <-wsedc.ctx.Done():
			return 0, io.ErrClosedPipe
		case <-wsedc.dialed:
			return wsedc.conn.Write(b)
		default:
		}
	}

	wsedc.dialMu.Lock()
	if wsedc.ctx.Err() != nil {
		wsedc.dialMu.Unlock()
		return 0, io.ErrClosedPipe
	}
	select {
	case <-wsedc.dialed:
		wsedc.dialMu.Unlock()
		return wsedc.conn.Write(b)
	default:
		n, err := wsedc.dialLocked(b)
		wsedc.dialMu.Unlock()
		return n, err
	}
}

func (wsedc *websocketWithEarlyDataConn) WriteBuffer(buffer *buf.Buffer) error {
	if wsedc.ctx.Err() != nil {
		buffer.Release()
		return io.ErrClosedPipe
	}
	if wsedc.earlyDone != nil {
		select {
		case <-wsedc.ctx.Done():
			buffer.Release()
			return io.ErrClosedPipe
		case <-wsedc.earlyDone:
			return wsedc.conn.WriteBuffer(buffer)
		default:
		}
	} else {
		select {
		case <-wsedc.ctx.Done():
			buffer.Release()
			return io.ErrClosedPipe
		case <-wsedc.dialed:
			return wsedc.conn.WriteBuffer(buffer)
		default:
		}
	}

	wsedc.dialMu.Lock()
	if wsedc.ctx.Err() != nil {
		wsedc.dialMu.Unlock()
		buffer.Release()
		return io.ErrClosedPipe
	}
	select {
	case <-wsedc.dialed:
		wsedc.dialMu.Unlock()
		return wsedc.conn.WriteBuffer(buffer)
	default:
		defer buffer.Release()
		_, err := wsedc.dialLocked(buffer.Bytes())
		wsedc.dialMu.Unlock()
		return err
	}
}

func (wsedc *websocketWithEarlyDataConn) Read(b []byte) (int, error) {
	if wsedc.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	select {
	case <-wsedc.ctx.Done():
		return 0, io.ErrClosedPipe
	case <-wsedc.dialed:
		if wsedc.ctx.Err() != nil {
			return 0, io.ErrClosedPipe
		}
		return wsedc.conn.Read(b)
	}
}

func (wsedc *websocketWithEarlyDataConn) Close() error {
	wsedc.cancel()
	if wsedc.aborted.Load() {
		return wsedc.underlay.Close()
	}
	select {
	case <-wsedc.dialed:
		return wsedc.conn.Close()
	default:
		return wsedc.underlay.Close()
	}
}

func (wsedc *websocketWithEarlyDataConn) LocalAddr() net.Addr {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.LocalAddr()
	default:
		return wsedc.underlay.LocalAddr()
	}
}

func (wsedc *websocketWithEarlyDataConn) RemoteAddr() net.Addr {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.RemoteAddr()
	default:
		return wsedc.underlay.RemoteAddr()
	}
}

func (wsedc *websocketWithEarlyDataConn) SetDeadline(t time.Time) error {
	if err := wsedc.SetReadDeadline(t); err != nil {
		return err
	}
	return wsedc.SetWriteDeadline(t)
}

func (wsedc *websocketWithEarlyDataConn) SetReadDeadline(t time.Time) error {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.SetReadDeadline(t)
	default:
		return nil
	}
}

func (wsedc *websocketWithEarlyDataConn) SetWriteDeadline(t time.Time) error {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.SetWriteDeadline(t)
	default:
		return nil
	}
}

func (wsedc *websocketWithEarlyDataConn) FrontHeadroom() int {
	return maxFrameHeaderLen
}

func (wsedc *websocketWithEarlyDataConn) Upstream() any {
	return wsedc.underlay
}

//func (wsedc *websocketWithEarlyDataConn) LazyHeadroom() bool {
//	return wsedc.Conn == nil
//}
//
//func (wsedc *websocketWithEarlyDataConn) Upstream() any {
//	if wsedc.Conn == nil { // ensure return a nil interface not an interface with nil value
//		return nil
//	}
//	return wsedc.Conn
//}

func (wsedc *websocketWithEarlyDataConn) NeedHandshake() bool {
	select {
	case <-wsedc.dialed:
		return false
	default:
		return true
	}
}

func streamWebsocketWithEarlyDataConn(conn net.Conn, c *WebsocketConfig) (net.Conn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	conn = &websocketWithEarlyDataConn{
		dialed:    make(chan struct{}),
		earlyDone: make(chan struct{}),
		cancel:    cancel,
		ctx:       ctx,
		underlay:  conn,
		config:    c,
	}
	// websocketWithEarlyDataConn can't correct handle Deadline
	// it will not apply the already set Deadline after Dial()
	// so call N.NewDeadlineConn to add a safe wrapper
	return N.NewDeadlineConn(conn), nil
}

func streamWebsocketConn(ctx context.Context, conn net.Conn, c *WebsocketConfig, earlyData *bytes.Buffer) (_ net.Conn, err error) {
	u, err := url.Parse(c.Path)
	if err != nil {
		return nil, fmt.Errorf("parse url %s error: %w", c.Path, err)
	}

	uri := url.URL{
		Scheme:   "ws",
		Host:     net.JoinHostPort(c.Host, c.Port),
		Path:     u.Path,
		RawQuery: u.RawQuery,
	}

	if !strings.HasPrefix(uri.Path, "/") {
		uri.Path = "/" + uri.Path
	}

	if c.TLS {
		uri.Scheme = "wss"
		config := c.TLSConfig
		if config == nil { // The config cannot be nil
			config = &tls.Config{NextProtos: []string{"http/1.1"}}
		}
		if config.ServerName == "" && !config.InsecureSkipVerify { // users must set either ServerName or InsecureSkipVerify in the config.
			config = config.Clone()
			config.ServerName = c.Host
		}

		// P29: same default as StreamTLSConn: chrome unless client-fingerprint is "none".
		if clientFingerprint, ok := tlsC.GetClientFingerprint(c.ClientFingerprint); ok {
			tlsConfig := tlsC.UConfig(config)
			err = c.ECHConfig.ClientHandleUTLS(ctx, tlsConfig)
			if err != nil {
				return nil, err
			}
			tlsC.EnableResumption(tlsConfig, c.SessionCache, clientFingerprint)
			tlsConfig.KeyLogWriter = dialreport.HandshakeLog(ctx) // P91
			tlsConn := tlsC.UClient(conn, tlsConfig, clientFingerprint)
			if err = tlsC.BuildWebsocketHandshakeState(tlsConn); err != nil {
				return nil, fmt.Errorf("parse url %s error: %w", c.Path, err)
			}
			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				return nil, err
			}
			tlsC.ReleaseHandshakeState(tlsConn)
			conn = tlsConn
		} else {
			err = c.ECHConfig.ClientHandle(ctx, config)
			if err != nil {
				return nil, err
			}
			if keyLog := dialreport.HandshakeLog(ctx); keyLog != nil { // P91
				config = config.Clone() // the caller may use it again
				config.KeyLogWriter = keyLog
			}
			tlsConn := tls.Client(conn, config)
			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				return nil, err
			}
			conn = tlsConn
		}
	}

	request := &http.Request{
		Method: http.MethodGet,
		URL:    &uri,
		Header: c.Headers.Clone(),
		Host:   c.Host,
	}

	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")

	if host := request.Header.Get("Host"); host != "" {
		// For client requests, Host optionally overrides the Host
		// header to send. If empty, the Request.Write method uses
		// the value of URL.Host. Host may contain an international
		// domain name.
		request.Host = host
	}
	request.Header.Del("Host")

	var secKey string
	if !c.V2rayHttpUpgrade {
		const nonceKeySize = 16
		// NOTE: bts does not escape.
		bts := make([]byte, nonceKeySize)
		if _, err = rand.Read(bts); err != nil {
			return nil, fmt.Errorf("rand read error: %w", err)
		}
		secKey = base64.StdEncoding.EncodeToString(bts)
		request.Header.Set("Sec-WebSocket-Version", "13")
		request.Header.Set("Sec-WebSocket-Key", secKey)
	}

	if earlyData != nil {
		earlyDataString := earlyData.String()
		if c.EarlyDataHeaderName == "" {
			uri.Path += earlyDataString
		} else {
			request.Header.Set(c.EarlyDataHeaderName, earlyDataString)
		}
	}

	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, conn)
		defer done(&err)
	}

	if browser := upgradeBrowser(c.ClientFingerprint); browser != "" {
		err = writeBrowserUpgrade(conn, request, browser, c.TLS)
	} else {
		err = request.Write(conn)
	}
	if err != nil {
		return nil, err
	}
	bufferedConn := N.NewBufferedConn(conn)

	if c.V2rayHttpUpgrade && c.V2rayHttpUpgradeFastOpen {
		return N.NewEarlyConn(bufferedConn, func() error {
			response, err := http.ReadResponse(bufferedConn.Reader(), request)
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusSwitchingProtocols ||
				!strings.EqualFold(response.Header.Get("Connection"), "upgrade") ||
				!strings.EqualFold(response.Header.Get("Upgrade"), "websocket") {
				return fmt.Errorf("unexpected status: %s", response.Status)
			}
			return nil
		}), nil
	}

	response, err := http.ReadResponse(bufferedConn.Reader(), request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(response.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(response.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("unexpected status: %s", response.Status)
	}

	if c.V2rayHttpUpgrade {
		return bufferedConn, nil
	}

	if log.Level() == log.DEBUG { // we might not check this for performance
		secAccept := response.Header.Get("Sec-Websocket-Accept")
		const acceptSize = 28 // base64.StdEncoding.EncodedLen(sha1.Size)
		if lenSecAccept := len(secAccept); lenSecAccept != acceptSize {
			return nil, fmt.Errorf("unexpected Sec-Websocket-Accept length: %d", lenSecAccept)
		}
		if N.GetWebSocketSecAccept(secKey) != secAccept {
			return nil, errors.New("unexpected Sec-Websocket-Accept")
		}
	}

	conn = newWebsocketConn(bufferedConn, ws.StateClientSide)
	// websocketConn can't correct handle ReadDeadline
	// so call N.NewDeadlineConn to add a safe wrapper
	return N.NewDeadlineConn(conn), nil
}

func StreamWebsocketConn(ctx context.Context, conn net.Conn, c *WebsocketConfig) (net.Conn, error) {
	if u, err := url.Parse(c.Path); err == nil {
		if q := u.Query(); q.Get("ed") != "" {
			if ed, err := strconv.Atoi(q.Get("ed")); err == nil {
				c.MaxEarlyData = ed
				c.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
				q.Del("ed")
				u.RawQuery = q.Encode()
				c.Path = u.String()
			}
		}
	}

	if c.MaxEarlyData > 0 {
		return streamWebsocketWithEarlyDataConn(conn, c)
	}

	return streamWebsocketConn(ctx, conn, c, nil)
}

func newWebsocketConn(conn net.Conn, state ws.State) *websocketConn {
	wsc := &websocketConn{
		Conn:      conn,
		state:     state,
		rawWriter: N.NewExtendedWriter(conn),
	}
	// Read incoming control payloads without holding writeMu so a stalled Ping/Pong
	// cannot block concurrent outbound Write calls or defeat SetWriteDeadline; only
	// acquire writeMu to emit the complete buffered control response frame atomically.
	controlHandler := func(h ws.Header, r io.Reader) error {
		var out bytes.Buffer
		err := wsutil.ControlFrameHandler(&out, state)(h, r)
		if out.Len() > 0 {
			wsc.writeMu.Lock()
			_, writeErr := wsc.Conn.Write(out.Bytes())
			wsc.writeMu.Unlock()
			if err == nil {
				err = writeErr
			}
		}
		return err
	}
	wsc.reader = &wsutil.Reader{
		Source:          conn,
		State:           state,
		SkipHeaderCheck: true,
		CheckUTF8:       false,
		OnIntermediate:  controlHandler,
	}
	wsc.controlHandler = controlHandler
	return wsc
}

var replacer = strings.NewReplacer("+", "-", "/", "_", "=", "")

func decodeEd(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(replacer.Replace(s))
}

func decodeXray0rtt(requestHeader http.Header) []byte {
	// read inHeader's `Sec-WebSocket-Protocol` for Xray's 0rtt ws
	if secProtocol := requestHeader.Get("Sec-WebSocket-Protocol"); len(secProtocol) > 0 {
		if edBuf, err := decodeEd(secProtocol); err == nil { // sure could base64 decode
			return edBuf
		}
	}
	return nil
}

func IsWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func IsV2rayHttpUpdate(r *http.Request) bool {
	return IsWebSocketUpgrade(r) && r.Header.Get("Sec-WebSocket-Key") == ""
}

var ErrNotWebSocketUpgrade = errors.New("not a websocket upgrade request")

func StreamUpgradedWebsocketConn(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	var conn net.Conn
	var rw *bufio.ReadWriter
	var err error
	if !IsWebSocketUpgrade(r) {
		return nil, ErrNotWebSocketUpgrade
	}
	hijacker, canHijack := w.(http.Hijacker)
	if !canHijack {
		return nil, errors.New("invalid connection, maybe HTTP/2")
	}
	isRaw := IsV2rayHttpUpdate(r)
	w.Header().Set("Connection", "upgrade")
	w.Header().Set("Upgrade", "websocket")
	if !isRaw {
		w.Header().Set("Sec-Websocket-Accept", N.GetWebSocketSecAccept(r.Header.Get("Sec-WebSocket-Key")))
	}
	w.WriteHeader(http.StatusSwitchingProtocols)
	if flusher, isFlusher := w.(interface{ FlushError() error }); isFlusher && writeHeaderShouldFlush {
		err = flusher.FlushError()
		if err != nil {
			return nil, fmt.Errorf("flush response: %w", err)
		}
	}
	conn, rw, err = hijacker.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack failed: %w", err)
	}

	// rw.Writer was flushed, so we only need warp rw.Reader
	conn = N.WarpConnWithBioReader(conn, rw.Reader)

	if !isRaw {
		conn = newWebsocketConn(conn, ws.StateServerSide)
		// websocketConn can't correct handle ReadDeadline
		// so call N.NewDeadlineConn to add a safe wrapper
		conn = N.NewDeadlineConn(conn)
	}

	if edBuf := decodeXray0rtt(r.Header); len(edBuf) > 0 {
		// The header carries the first application bytes, so they must precede
		// any subsequent data already buffered by the HTTP reader.
		if bufConn, ok := conn.(*N.BufferedConn); ok {
			bufConn.PrependData(edBuf)
		} else {
			conn = N.NewCachedConn(conn, edBuf)
		}

	}

	return conn, nil
}

package outboundgroup

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialreport"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// P77: transports that return a stream before the server has said anything.
// These tests run real groups over the real outbounds and inbounds of the core. The path to
// the server goes through a relay that can go silent.

const (
	lateUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
	lateHang = "hang.test" // a site that never answers
)

// silentRelay forwards TCP and UDP to a server until it goes silent.
type silentRelay struct {
	silent atomic.Bool
	port   int
}

func newSilentRelay(t testing.TB, server string) *silentRelay {
	r := &silentRelay{}
	var ln net.Listener
	var pc net.PacketConn
	for i := 0; ln == nil; i++ { // Windows keeps some ports for itself, whole ranges of UDP ones
		var err error
		pc, err = net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err != nil {
			ln = nil
			_ = pc.Close()
			require.Less(t, i, 50, "no port for both: %v", err)
		}
	}
	r.port = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { _ = ln.Close(); _ = pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", server)
			if err != nil {
				_ = c.Close()
				continue
			}
			go r.pump(c, s)
			go r.pump(s, c)
		}
	}()
	go func() {
		to := map[string]net.Conn{}
		b := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				for _, s := range to {
					_ = s.Close()
				}
				return
			}
			if r.silent.Load() {
				continue
			}
			s := to[from.String()]
			if s == nil {
				if s, err = net.Dial("udp", server); err != nil {
					continue
				}
				to[from.String()] = s
				go func() {
					b := make([]byte, 65536)
					for {
						n, err := s.Read(b)
						if err != nil {
							return
						}
						if !r.silent.Load() {
							_, _ = pc.WriteTo(b[:n], from)
						}
					}
				}()
			}
			_, _ = s.Write(b[:n])
		}
	}()
	return r
}

func (r *silentRelay) pump(from, to net.Conn) {
	defer from.Close()
	defer to.Close()
	b := make([]byte, 32768)
	for {
		n, err := from.Read(b)
		if err != nil {
			return
		}
		if r.silent.Load() {
			continue
		}
		if _, err = to.Write(b[:n]); err != nil {
			return
		}
	}
}

// lateSite is what is behind a server.
type lateSite struct{ checks atomic.Int32 }

func (s *lateSite) HandleTCPConn(c net.Conn, m *C.Metadata) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		if m.Host == lateHang {
			_, _ = io.Copy(io.Discard, c)
			return
		}
		if m.Host == "check.test" {
			s.checks.Add(1)
		}
		_, _ = io.Copy(io.Discard, req.Body)
		if _, err = io.WriteString(c, "HTTP/1.1 204 No Content\r\n\r\n"); err != nil {
			return
		}
	}
}
func (s *lateSite) HandleUDPPacket(p C.UDPPacket, _ *C.Metadata) { p.Drop() }
func (s *lateSite) NatTable() C.NatTable                         { return nil }

var lateCert, lateKey, latePrint, _ = ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)

type lateNode struct {
	outbound.ProxyAdapter
	relay *silentRelay // the way that goes silent
	site  *lateSite
}

func lateListen(t testing.TB, in C.InboundListener, err error, site *lateSite) string {
	require.NoError(t, err)
	require.NoError(t, in.Listen(site))
	t.Cleanup(func() { _ = in.Close() })
	return in.Address()
}

// namedCert is lateCert with a DNS name: Naive verifies the name whatever the CA.
func namedCert(t testing.TB, name string) string {
	pair, err := tls.X509KeyPair([]byte(lateCert), []byte(lateKey))
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)
	cert.DNSNames = []string{name}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, cert.PublicKey, pair.PrivateKey)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newLateNode(t testing.TB, name, kind string) *lateNode {
	n := &lateNode{site: &lateSite{}}
	base := inbound.BaseOption{NameStr: name, Listen: "127.0.0.1", Port: "0"}
	var err error
	switch kind {
	case "hysteria2":
		in, inErr := inbound.NewHysteria2(&inbound.Hysteria2Option{BaseOption: base, Users: map[string]string{"u": lateUUID}, Certificate: lateCert, PrivateKey: lateKey})
		n.relay = newSilentRelay(t, lateListen(t, in, inErr, n.site))
		n.ProxyAdapter, err = outbound.NewHysteria2(outbound.Hysteria2Option{Name: name, Server: "127.0.0.1", Port: n.relay.port, Password: lateUUID, Fingerprint: latePrint})
	case "tuic":
		in, inErr := inbound.NewTuic(&inbound.TuicOption{BaseOption: base, Users: map[string]string{lateUUID: lateUUID}, Certificate: lateCert, PrivateKey: lateKey, AuthenticationTimeout: 5000})
		n.relay = newSilentRelay(t, lateListen(t, in, inErr, n.site))
		n.ProxyAdapter, err = outbound.NewTuic(outbound.TuicOption{Name: name, Server: "127.0.0.1", Port: n.relay.port, UUID: lateUUID, Password: lateUUID, Fingerprint: latePrint})
	case "sudoku v2", "sudoku v2 quic":
		serverKey, serverPub := session.GenerateKey()
		userKey, _ := session.GenerateKey()
		credential, credErr := session.Credential(userKey)
		require.NoError(t, credErr)
		mode := "off"
		if kind == "sudoku v2 quic" {
			mode = "force"
		}
		in, inErr := inbound.NewSudoku(&inbound.SudokuOption{BaseOption: base, Key: serverKey, Users: []inbound.SudokuUser{{Key: credential}}, UDPMode: mode})
		n.relay = newSilentRelay(t, lateListen(t, in, inErr, n.site))
		n.ProxyAdapter, err = outbound.NewSudoku(outbound.SudokuOption{Name: name, Server: "127.0.0.1", Port: n.relay.port, Key: userKey, ServerKey: serverPub, UDPMode: mode, Conns: 1})
	case "naive", "naive quic":
		cert, protocol, network := namedCert(t, "proxy.test"), "https", []string{"tcp"}
		if kind == "naive quic" {
			protocol, network = "quic", []string{"udp"}
		}
		in, inErr := inbound.NewNaive(&inbound.NaiveOption{BaseOption: base, Users: []inbound.AuthUser{{Username: "u", Password: lateUUID}}, Certificate: cert, PrivateKey: lateKey, Network: network})
		n.relay = newSilentRelay(t, lateListen(t, in, inErr, n.site))
		n.ProxyAdapter, err = outbound.NewNaive(outbound.NaiveOption{Name: name, Server: "127.0.0.1", Port: n.relay.port, UserName: "u", Password: lateUUID, Protocol: protocol, SNI: "proxy.test", CA: cert})
	default:
		server := inbound.VlessOption{BaseOption: base, Users: []inbound.VlessUser{{Username: "u", UUID: lateUUID}}, Certificate: lateCert, PrivateKey: lateKey}
		client := outbound.VlessOption{Name: name, Server: "127.0.0.1", UUID: lateUUID, TLS: true, Fingerprint: latePrint}
		switch kind {
		case "grpc", "mux.cool over grpc":
			server.GrpcServiceName = "GunService"
			client.Network = "grpc"
			client.GrpcOpts = outbound.GrpcOptions{GrpcServiceName: "GunService"}
		case "split packet-up", "split stream-up":
			server.XHTTPConfig = inbound.XHTTPConfig{Path: "/x", Mode: "auto"}
			client.Network = "xhttp"
			client.ALPN = []string{"h2"}
			client.XHTTPOpts = outbound.XHTTPOptions{Path: "/x", Mode: kind[len("split "):]}
		}
		in, inErr := inbound.NewVless(&server)
		address := lateListen(t, in, inErr, n.site)
		n.relay = newSilentRelay(t, address)
		client.Port = n.relay.port
		if client.Network == "xhttp" { // the way down never goes silent
			down, host := newSilentRelay(t, address).port, "127.0.0.1"
			client.XHTTPOpts.DownloadSettings = &outbound.XHTTPDownloadSettings{Server: &host, Port: &down}
		}
		n.ProxyAdapter, err = outbound.NewVless(client)
		require.NoError(t, err)
		switch kind {
		case "mux.cool", "mux.cool over grpc":
			n.ProxyAdapter, err = outbound.NewMuxCool(outbound.MuxCoolOption{Enabled: true}, n.ProxyAdapter)
		case "smux", "yamux", "h2mux":
			n.ProxyAdapter, err = outbound.NewSingMux(outbound.SingMuxOption{Enabled: true, Protocol: kind}, n.ProxyAdapter)
		}
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = n.ProxyAdapter.Close() })
	return n
}

func lateGroup(nodes ...*lateNode) (*Fallback, []C.Proxy) {
	var members []C.Proxy
	for _, n := range nodes {
		members = append(members, adapter.NewProxy(n))
	}
	gb := NewGroupBase(GroupBaseOption{Name: "g", Type: C.Fallback, TestTimeout: 5000, MaxFailedTimes: 5,
		Providers: []P.ProxyProvider{&stubProvider{name: "p", proxies: members}}, TransferURL: xhttpCheckURL, TransferState: xhttpCheckURL})
	return &Fallback{GroupBase: gb, testUrl: xhttpCheckURL, testState: xhttpCheckURL}, members
}

func lateOpen(g C.ProxyAdapter, host string) (C.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return g.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 80, SrcIP: netip.MustParseAddr("127.0.0.1")})
}

// lateAsk sends a request and waits for the answer like the relay of the tunnel does: a write
// may hang, and only the end of the read frees the app.
func lateAsk(c net.Conn, host string, budget time.Duration) error {
	done := make(chan error, 2)
	go func() {
		if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
			done <- err
		}
	}()
	go func() {
		_, err := http.ReadResponse(bufio.NewReader(c), nil)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(budget):
		return context.DeadlineExceeded
	}
}

func lateRequest(g C.ProxyAdapter, host string, budget time.Duration) error {
	c, err := lateOpen(g, host)
	if err != nil {
		return err
	}
	defer c.Close()
	return lateAsk(c, host, budget)
}

var lateKinds = []string{"hysteria2", "tuic", "grpc", "mux.cool", "mux.cool over grpc", "smux", "yamux", "h2mux", "split packet-up", "split stream-up",
	"naive", "naive quic", "sudoku v2", "sudoku v2 quic"}

// The server goes silent and apps ask again and again, each with its own timeout. The group
// goes on through the other server, and a stream that hangs is closed.
func TestLateAnswerLeave(t *testing.T) {
	for _, kind := range lateKinds {
		kind := kind
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			a, b := newLateNode(t, "a", kind), newLateNode(t, "b", "vless")
			g, members := lateGroup(a, b)
			for i := 0; i < 3; i++ {
				require.NoError(t, lateRequest(g, "site.test", 5*time.Second))
			}
			require.Equal(t, "a", g.Now())
			a.relay.silent.Store(true)
			start := time.Now()
			hung := make(chan time.Duration, 1)
			go func() { // an app without a timeout of its own
				_ = lateRequest(g, "site.test", 40*time.Second)
				hung <- time.Since(start)
			}()
			failed := 0
			for ; time.Since(start) < 40*time.Second && lateRequest(g, "site.test", 2*time.Second) != nil; failed++ {
			}
			back, ended := time.Since(start), <-hung
			t.Logf("RESULT %s: works again after %.1f s, %d requests failed, the hanging one ended after %.1f s", kind, back.Seconds(), failed, ended.Seconds())
			limit := 9 * time.Second
			switch kind {
			case "smux", "yamux", "h2mux":
				// sing-mux holds its lock while it opens a connection, up to 5 s, and the check of
				// the member may have to wait for it. Without P77 the app hangs for 40 s.
				limit = 20 * time.Second
			}
			require.Less(t, back, limit)
			require.Less(t, ended, limit, "the app hangs on a dead stream")
			require.Equal(t, "b", g.Now())
			require.False(t, members[0].AliveForTestUrl(xhttpCheckURL))
		})
	}
}

// The group left while the dial was in progress. The stream it gets now is on a dead connection.
func TestLateAnswerAfterLeave(t *testing.T) {
	g := earlyGroup(C.Fallback, hang("a", 0, 0)).(*Fallback)
	_, report := dialreport.With(context.Background())
	require.False(t, g.awaitAnswer(&hangingDial{moved: true}, report, nil))
}

// A site that does not answer is no reason to leave the server, and the checks it causes get
// rare. An app that has sent nothing causes none.
func TestLateAnswerSilentSite(t *testing.T) {
	for _, kind := range lateKinds {
		kind := kind
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			a, b := newLateNode(t, "a", kind), newLateNode(t, "b", "vless")
			g, members := lateGroup(a, b)
			var quiet []C.Conn // the first one opens the connection, the second one joins it
			for i := 0; i < 2; i++ {
				c, err := lateOpen(g, "site.test")
				require.NoError(t, err)
				defer c.Close()
				if i == 0 {
					time.Sleep(earlyLeaveAfter + time.Second)
					require.Zero(t, a.site.checks.Load()+b.site.checks.Load(), "nothing was asked on the new connection")
					require.NoError(t, lateRequest(g, "site.test", 5*time.Second))
					if kind == "h2mux" { // sing-mux itself drops a stream that gets nothing for 5 s
						require.NoError(t, lateAsk(c, "site.test", 5*time.Second))
						continue
					}
				}
				quiet = append(quiet, c)
			}
			time.Sleep(earlyLeaveAfter + time.Second)
			require.Zero(t, a.site.checks.Load()+b.site.checks.Load(), "nothing was asked, nothing to wait for")
			for _, c := range quiet {
				require.NoError(t, lateAsk(c, "site.test", 5*time.Second))
			}

			var wg sync.WaitGroup
			for i := 0; i < 5; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_ = lateRequest(g, lateHang, 7*time.Second)
				}()
			}
			wg.Wait()
			require.Equal(t, "a", g.Now())
			require.True(t, members[0].AliveForTestUrl(xhttpCheckURL))
			require.LessOrEqual(t, a.site.checks.Load(), int32(1))
			require.LessOrEqual(t, b.site.checks.Load(), int32(1))
			require.NoError(t, lateRequest(g, "site.test", 5*time.Second))
		})
	}
}

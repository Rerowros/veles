package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	D "github.com/miekg/dns"
)

func serveExpiredAnswer(q *D.Msg, ip string, ttl uint32) *D.Msg {
	reply := new(D.Msg)
	reply.SetReply(q)
	reply.Answer = []D.RR{&D.A{Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: ttl}, A: net.ParseIP(ip).To4()}}
	return reply
}

type refreshUpstream struct {
	started chan struct{}
	release chan struct{}
	ttl     uint32
	calls   atomic.Int32
}

func (u *refreshUpstream) ExchangeContext(ctx context.Context, q *D.Msg) (*D.Msg, error) {
	if u.calls.Add(1) == 1 && u.started != nil {
		close(u.started)
	}
	if u.release != nil {
		select {
		case <-u.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return serveExpiredAnswer(q, "192.0.2.2", u.ttl), nil
}
func (*refreshUpstream) Address() string  { return "test" }
func (*refreshUpstream) ResetConnection() {}

type notifyingCache struct {
	dnsCache
	stored  chan struct{}
	deleted chan struct{}
}

func (c notifyingCache) SetWithExpire(key string, value *D.Msg, expires time.Time) {
	c.dnsCache.SetWithExpire(key, value, expires)
	if c.stored != nil {
		select {
		case c.stored <- struct{}{}:
		default:
		}
	}
}

func (c notifyingCache) Delete(key string) {
	c.dnsCache.Delete(key)
	if c.deleted != nil {
		select {
		case c.deleted <- struct{}{}:
		default:
		}
	}
}

func TestServeExpired(t *testing.T) {
	for _, alg := range []string{"lru", "arc"} {
		for _, tc := range []struct {
			name        string
			disable     bool
			window, age time.Duration
			stale       bool
		}{
			{"default enabled", false, 0, 48 * time.Hour, true},
			{"explicitly disabled", true, 0, time.Minute, false},
			{"past window", false, time.Second, time.Minute, false},
			{"within window", false, time.Minute, time.Second, true},
		} {
			t.Run(alg+"/"+tc.name, func(t *testing.T) {
				q := new(D.Msg)
				q.SetQuestion("stale.example.", D.TypeA)
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				up := &refreshUpstream{started: make(chan struct{}), release: make(chan struct{}), ttl: 60}
				r := NewResolver(Config{CacheAlgorithm: alg, DisableServeExpired: tc.disable, ServeExpiredTTL: tc.window}).Resolver
				r.main = []dnsClient{up}
				r.cache.SetWithExpire(q.Question[0].String(), serveExpiredAnswer(q, "192.0.2.1", 60), time.Now().Add(-tc.age))
				stored := make(chan struct{}, 1)
				r.cache = notifyingCache{dnsCache: r.cache, stored: stored}
				if tc.stale {
					// Launch 64 concurrent callers behind a barrier while the single refresh upstream is held open.
					const callers = 64
					start := make(chan struct{})
					errs := make(chan error, callers)
					var wg sync.WaitGroup
					wg.Add(callers)
					for i := 0; i < callers; i++ {
						go func() {
							defer wg.Done()
							<-start
							msg, err := r.ExchangeContext(ctx, q.Copy())
							if err != nil {
								errs <- err
								return
							}
							if len(msg.Answer) == 0 {
								errs <- context.DeadlineExceeded
								return
							}
							if a := msg.Answer[0].(*D.A); a.A.String() != "192.0.2.1" || a.Hdr.Ttl != 1 {
								errs <- &net.AddrError{Err: "unexpected stale answer", Addr: a.String()}
							}
						}()
					}
					close(start)
					wg.Wait()
					close(errs)
					for err := range errs {
						t.Fatal(err)
					}
					select {
					case <-up.started:
					case <-ctx.Done():
						t.Fatal("refresh did not start")
					}
				}
				close(up.release)
				if tc.stale {
					select {
					case <-stored:
					case <-ctx.Done():
						t.Fatal("refresh did not populate the cache")
					}
				}
				msg, err := r.ExchangeContext(ctx, q)
				if err != nil {
					t.Fatal(err)
				}
				if ip := msg.Answer[0].(*D.A).A.String(); ip != "192.0.2.2" {
					t.Fatalf("got %s after refresh", ip)
				}
				if calls := up.calls.Load(); calls != 1 {
					t.Fatalf("got %d upstream queries, want one", calls)
				}
			})
		}
	}
}

func TestServeExpiredZeroTTLInvalidatesStaleEntry(t *testing.T) {
	for _, algo := range []string{"lru", "arc"} {
		t.Run(algo, func(t *testing.T) {
			q := new(D.Msg)
			q.SetQuestion("zero-ttl.example.", D.TypeA)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			up := &refreshUpstream{ttl: 0}
			r := NewResolver(Config{CacheAlgorithm: algo}).Resolver
			r.main = []dnsClient{up}
			r.cache.SetWithExpire(q.Question[0].String(), serveExpiredAnswer(q, "192.0.2.1", 60), time.Now().Add(-time.Minute))
			deleted := make(chan struct{}, 1)
			r.cache = notifyingCache{dnsCache: r.cache, deleted: deleted}

			msg, err := r.ExchangeContext(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if ip := msg.Answer[0].(*D.A).A.String(); ip != "192.0.2.1" {
				t.Fatalf("expected stale 192.0.2.1 first, got %s", ip)
			}
			select {
			case <-deleted:
			case <-ctx.Done():
				t.Fatal("TTL=0 refresh did not invalidate stale cache entry")
			}
			if _, _, ok := r.cache.GetWithExpire(q.Question[0].String()); ok {
				t.Fatal("stale entry remained in cache after TTL=0 refresh")
			}
		})
	}
}

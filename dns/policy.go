package dns

import (
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
)

type dnsPolicy interface {
	Match(domain string) []dnsClient
	// rangeClients calls fn for every client of the policy; a client used by
	// several domains is passed several times.
	rangeClients(fn func(c dnsClient))
}

type domainTriePolicy struct {
	*trie.DomainTrie[[]dnsClient]
}

func (p domainTriePolicy) Match(domain string) []dnsClient {
	record := p.DomainTrie.Search(domain)
	if record != nil {
		return record.Data()
	}
	return nil
}

func (p domainTriePolicy) rangeClients(fn func(c dnsClient)) {
	p.DomainTrie.Foreach(func(_ string, clients []dnsClient) bool {
		for _, c := range clients {
			fn(c)
		}
		return true
	})
}

type domainMatcherPolicy struct {
	matcher    C.DomainMatcher
	dnsClients []dnsClient
}

func (p domainMatcherPolicy) Match(domain string) []dnsClient {
	if p.matcher.MatchDomain(domain) {
		return p.dnsClients
	}
	return nil
}

func (p domainMatcherPolicy) rangeClients(fn func(c dnsClient)) {
	for _, c := range p.dnsClients {
		fn(c)
	}
}

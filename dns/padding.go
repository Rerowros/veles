package dns

import (
	D "github.com/miekg/dns"
)

const (
	defaultEDNS0PaddingBlock = 128
	maxDNSMsgPackSize        = 65535
)

// padDNSMsgToBlock appends an RFC 8467 EDNS0 PADDING option (code 12) so the
// wire-packed DNS query is a multiple of blockSize bytes while preserving any
// existing EDNS0 options (such as ECS) on a cloned slice and ensuring UDPSize >= 1232.
// If padding would push the packed DNS message past 65535 bytes, the message is left unpadded.
func padDNSMsgToBlock(m *D.Msg, blockSize int) {
	if m == nil || blockSize <= 1 {
		return
	}
	hadOPT := m.IsEdns0() != nil
	opt := m.IsEdns0()
	var origOptions []D.EDNS0
	var origUDPSize uint16
	if opt == nil {
		m.SetEdns0(4096, false)
		opt = m.IsEdns0()
	} else {
		origOptions = opt.Option
		origUDPSize = opt.UDPSize()
		if origUDPSize < 1232 {
			opt.SetUDPSize(4096)
		}
		cloned := make([]D.EDNS0, 0, len(opt.Option)+1)
		for _, o := range opt.Option {
			if _, isPad := o.(*D.EDNS0_PADDING); !isPad {
				cloned = append(cloned, o)
			}
		}
		opt.Option = cloned
	}
	padOpt := &D.EDNS0_PADDING{}
	opt.Option = append(opt.Option, padOpt)

	raw, err := m.Pack()
	if err != nil || len(raw) > maxDNSMsgPackSize {
		restoreUnpaddedOPT(m, hadOPT, opt, origOptions, origUDPSize)
		return
	}
	if rem := len(raw) % blockSize; rem != 0 {
		need := blockSize - rem
		if len(raw)+need > maxDNSMsgPackSize {
			restoreUnpaddedOPT(m, hadOPT, opt, origOptions, origUDPSize)
			return
		}
		padOpt.Padding = make([]byte, need)
	}
}

func restoreUnpaddedOPT(m *D.Msg, hadOPT bool, opt *D.OPT, origOptions []D.EDNS0, origUDPSize uint16) {
	if !hadOPT {
		extra := m.Extra[:0]
		for _, rr := range m.Extra {
			if rr.Header().Rrtype != D.TypeOPT {
				extra = append(extra, rr)
			}
		}
		m.Extra = extra
		return
	}
	opt.SetUDPSize(origUDPSize)
	opt.Option = origOptions
}

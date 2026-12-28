package outboundgroup

import C "github.com/metacubex/mihomo/constant"

// dialedMemberError keeps the member a group really dialed when the dial
// fails. Unwrap(metadata, false) after the dial may already point at another
// member (round-robin has moved on), so the tunnel takes the chain for
// /connections/failed from this error. The message and errors.Is/As are those
// of the wrapped error.
type dialedMemberError struct {
	err    error
	group  string
	member C.Proxy
}

func withDialedMember(err error, group C.ProxyAdapter, member C.Proxy) error {
	if err == nil || member == nil {
		return err
	}
	return &dialedMemberError{err: err, group: group.Name(), member: member}
}

func (e *dialedMemberError) Error() string { return e.err.Error() }

func (e *dialedMemberError) Unwrap() error { return e.err }

// DialGroup is the name of the group that dialed DialedMember.
func (e *dialedMemberError) DialGroup() string { return e.group }

func (e *dialedMemberError) DialedMember() C.Proxy { return e.member }

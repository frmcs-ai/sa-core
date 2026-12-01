package runtime

import (
	"net"
	"strings"
)

// Checked encoders are the wire-message API. Never silently shorten invalid
// addresses or saturate integer fields (TS 29.244 §7.6.7 and §7.6.8).
func validIPs(v4, v6 net.IP) bool {
	return (v4 == nil || v4.To4() != nil) && (v6 == nil || (v6.To16() != nil && v6.To4() == nil))
}
func checkedValue(value []byte, decode func([]byte) error) ([]byte, error) {
	if len(value) > 65535 {
		return nil, ErrInvalidLength
	}
	if err := decode(value); err != nil {
		return nil, err
	}
	return value, nil
}
func (f *FSEID) EncodeChecked() ([]byte, error) {
	if f == nil || !validIPs(f.IPv4, f.IPv6) || (f.IPv4 == nil && f.IPv6 == nil) {
		return nil, ErrSemanticIncorrect
	}
	var check FSEID
	return checkedValue(f.Encode(), check.Decode)
}
func (n *NodeID) EncodeChecked() ([]byte, error) {
	if n == nil || !validIPs(n.IPv4, n.IPv6) {
		return nil, ErrSemanticIncorrect
	}
	if n.Type == 2 && !validLabels(n.FQDN) {
		return nil, ErrSemanticIncorrect
	}
	var check NodeID
	return checkedValue(n.Encode(), check.Decode)
}
func (f *FTEID) EncodeChecked() ([]byte, error) {
	if f == nil || !validIPs(f.IPv4, f.IPv6) || (f.CHID && !f.CH) {
		return nil, ErrSemanticIncorrect
	}
	var check FTEID
	return checkedValue(f.Encode(), check.Decode)
}
func (u *UEIPAddress) EncodeChecked() ([]byte, error) {
	if u == nil || !validIPs(u.IPv4, u.IPv6) {
		return nil, ErrSemanticIncorrect
	}
	var check UEIPAddress
	return checkedValue(u.Encode(), check.Decode)
}
func (o *OuterHeaderCreation) EncodeChecked() ([]byte, error) {
	if o == nil || !validIPs(o.IPv4, o.IPv6) || (o.Description&OHCDescCTAG != 0 && len(o.CTAG) != 3) || (o.Description&OHCDescSTAG != 0 && len(o.STAG) != 3) {
		return nil, ErrSemanticIncorrect
	}
	var check OuterHeaderCreation
	return checkedValue(o.Encode(), check.Decode)
}
func (m *MBR) EncodeChecked() ([]byte, error) {
	if m == nil || m.UL > 1<<40-1 || m.DL > 1<<40-1 {
		return nil, ErrSemanticIncorrect
	}
	return m.Encode(), nil
}

// TS 29.244 §8.2.117 references the label encoding in TS 23.003 §9.1.
func validLabels(value string) bool {
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
	}
	return true
}
func (a *APNDNN) EncodeChecked() ([]byte, error) {
	if a == nil || !validLabels(a.Value) {
		return nil, ErrSemanticIncorrect
	}
	var check APNDNN
	return checkedValue(a.Encode(), check.Decode)
}

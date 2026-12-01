package runtime

import "errors"

// IERequirement is generated from the local TS 29.244 message/group tables.
// Conditional presence requiring session/feature context remains a handler check.
type IERequirement struct {
	Type      uint16
	Name      string
	Mandatory bool
	Optional  bool
	Multiple  bool
}

// ForEachIEWithRules applies TS 29.244 V19.5.0 sections 7.6.6 and 7.6.10:
// required IEs must exist; an unspecified repetition keeps the FIRST instance.
// Rejection responses require Cause, not the success-only mandatory IEs
// (TS 29.244 section 7.2.3.2). Vendor IEs never alias a 3GPP type (section 8.1.1).
func (b *Buffer) ForEachIEWithRules(context string, rules []IERequirement, response bool, fn func(*DecodedIE) error) error {
	byType := make(map[uint16]IERequirement, len(rules))
	for _, rule := range rules {
		byType[rule.Type] = rule
	}
	var entries []*DecodedIE
	seen := make(map[uint16]bool, len(rules))
	rejected := false
	for !b.EOF() {
		offset := b.Offset()
		ie, err := b.DecodeIE()
		if err != nil {
			var offending uint16
			if offset+2 <= len(b.data) {
				offending = uint16(b.data[offset])<<8 | uint16(b.data[offset+1])
			}
			return NewDecodeError(context, "", offending, offset, err)
		}
		rule, known := byType[ie.Type]
		if !known {
			continue
		} // TS 29.244 sections 5.9 and 7.6.9.
		if seen[ie.Type] && !rule.Multiple {
			continue
		}
		seen[ie.Type] = true
		if response && ie.Type == 19 && len(ie.Value) > 0 {
			rejected = ie.Value[0] >= 64
		}
		entries = append(entries, ie)
	}
	for _, rule := range rules {
		if rule.Mandatory && !seen[rule.Type] && (!rejected || rule.Type == 19) {
			return NewDecodeError(context, rule.Name, rule.Type, b.Offset(), ErrMandatoryIEMissing)
		}
	}
	for _, ie := range entries {
		if ie.Type == 19 && len(ie.Value) > 0 && ie.Value[0] == 0 {
			return NewDecodeError(context, "Cause", 19, 0, ErrSemanticIncorrect)
		}
		if err := fn(ie); err != nil {
			if rejected && ie.Type != 19 {
				continue
			}
			// TS 29.244 §7.6.8: discard a semantically incorrect OPTIONAL IE.
			// Structural truncation is not semantic and must still be rejected.
			if byType[ie.Type].Optional && errors.Is(err, ErrSemanticIncorrect) {
				continue
			}
			return err
		}
	}
	return nil
}

package pfcp

import (
	"fmt"
	"maps"
)

// checkedManager captures backend errors even in shared IE helpers that only
// log them. TS 29.244 v19.5.0 §5.2.9 does not permit Request accepted after a
// failed rule application when partial success (PSUCC) was not negotiated.
// Stop issuing mutations at the first failure; callers own rollback.
type checkedManager struct {
	ManagerHook
	err error
}

func (h *checkedManager) apply(name string, f func() error) error {
	if h.err != nil {
		return h.err
	}
	if err := f(); err != nil {
		h.err = fmt.Errorf("%s: %w", name, err)
	}
	return h.err
}

func (h *checkedManager) CreateSession(imsi string, psi uint8, dnn string, sst uint8, sd, ueAddr uint32, pdnType uint8) error {
	return h.apply("CreateSession", func() error { return h.ManagerHook.CreateSession(imsi, psi, dnn, sst, sd, ueAddr, pdnType) })
}

func (h *checkedManager) DeleteSession(imsi string, psi uint8) error {
	return h.apply("DeleteSession", func() error { return h.ManagerHook.DeleteSession(imsi, psi) })
}

func (h *checkedManager) CommitSession(imsi string, psi uint8) error {
	return h.apply("CommitSession", func() error { return h.ManagerHook.CommitSession(imsi, psi) })
}

func (h *checkedManager) AddPDR(imsi string, psi uint8, id uint16, precedence uint32, source, qfi uint8, farID, qerID, urrID uint32, sdf string, ueIP, teid, n3IP uint32) error {
	return h.apply("AddPDR", func() error {
		return h.ManagerHook.AddPDR(imsi, psi, id, precedence, source, qfi, farID, qerID, urrID, sdf, ueIP, teid, n3IP)
	})
}

func (h *checkedManager) AddFAR(imsi string, psi uint8, id uint32, action, destination uint8, teid, peer uint32, port uint16, ohc uint8) error {
	return h.apply("AddFAR", func() error { return h.ManagerHook.AddFAR(imsi, psi, id, action, destination, teid, peer, port, ohc) })
}

func (h *checkedManager) AddQER(imsi string, psi uint8, id uint32, qfi, gateUL, gateDL uint8, mbrUL, mbrDL, gbrUL, gbrDL uint64) error {
	return h.apply("AddQER", func() error {
		return h.ManagerHook.AddQER(imsi, psi, id, qfi, gateUL, gateDL, mbrUL, mbrDL, gbrUL, gbrDL)
	})
}

func (h *checkedManager) AddURR(imsi string, psi uint8, id uint32, method uint8, trigger uint32, period uint32, volUL, volDL uint64, duration uint32) error {
	return h.apply("AddURR", func() error {
		return h.ManagerHook.AddURR(imsi, psi, id, method, trigger, period, volUL, volDL, duration)
	})
}

func (h *checkedManager) UpdateFAR(imsi string, psi uint8, id, teid, peer uint32, port uint16) error {
	return h.apply("UpdateFAR", func() error { return h.ManagerHook.UpdateFAR(imsi, psi, id, teid, peer, port) })
}

func (h *checkedManager) DeactivateDLFAR(imsi string, psi uint8, id uint32) error {
	return h.apply("DeactivateDLFAR", func() error { return h.ManagerHook.DeactivateDLFAR(imsi, psi, id) })
}

func (h *checkedManager) UpdatePDR(imsi string, psi uint8, id uint16, precedence uint32, source, qfi uint8, farID, qerID, urrID uint32, sdf string, ueIP, teid, n3IP uint32) error {
	return h.apply("UpdatePDR", func() error {
		return h.ManagerHook.UpdatePDR(imsi, psi, id, precedence, source, qfi, farID, qerID, urrID, sdf, ueIP, teid, n3IP)
	})
}

func (h *checkedManager) UpdateQER(imsi string, psi uint8, id uint32, qfi, gateUL, gateDL uint8, mbrUL, mbrDL, gbrUL, gbrDL uint64) error {
	return h.apply("UpdateQER", func() error {
		return h.ManagerHook.UpdateQER(imsi, psi, id, qfi, gateUL, gateDL, mbrUL, mbrDL, gbrUL, gbrDL)
	})
}

func (h *checkedManager) UpdateURR(imsi string, psi uint8, id uint32, method uint8, trigger uint32, period uint32, volUL, volDL uint64, duration uint32) error {
	return h.apply("UpdateURR", func() error {
		return h.ManagerHook.UpdateURR(imsi, psi, id, method, trigger, period, volUL, volDL, duration)
	})
}

func (h *checkedManager) RemovePDR(imsi string, psi uint8, id uint16) error {
	return h.apply("RemovePDR", func() error { return h.ManagerHook.RemovePDR(imsi, psi, id) })
}

func (h *checkedManager) RemoveFAR(imsi string, psi uint8, id uint32) error {
	return h.apply("RemoveFAR", func() error { return h.ManagerHook.RemoveFAR(imsi, psi, id) })
}

func (h *checkedManager) RemoveQER(imsi string, psi uint8, id uint32) error {
	return h.apply("RemoveQER", func() error { return h.ManagerHook.RemoveQER(imsi, psi, id) })
}

func (h *checkedManager) RemoveURR(imsi string, psi uint8, id uint32) error {
	return h.apply("RemoveURR", func() error { return h.ManagerHook.RemoveURR(imsi, psi, id) })
}

func (h *checkedManager) SetSessionAMBR(imsi string, psi uint8, ul, dl uint64) error {
	return h.apply("SetSessionAMBR", func() error { return h.ManagerHook.SetSessionAMBR(imsi, psi, ul, dl) })
}

func (h *checkedManager) RegisterTEID(teid uint32, imsi string, psi, direction uint8) error {
	return h.apply("RegisterTEID", func() error { return h.ManagerHook.RegisterTEID(teid, imsi, psi, direction) })
}

func (h *checkedManager) RegisterUEIP(ip uint32, imsi string, psi uint8) error {
	return h.apply("RegisterUEIP", func() error { return h.ManagerHook.RegisterUEIP(ip, imsi, psi) })
}

func (h *checkedManager) UnregisterTEID(teid uint32) error {
	return h.apply("UnregisterTEID", func() error { return h.ManagerHook.UnregisterTEID(teid) })
}

func (h *checkedManager) UnregisterUEIP(ip uint32) error {
	return h.apply("UnregisterUEIP", func() error { return h.ManagerHook.UnregisterUEIP(ip) })
}

func (h *checkedManager) UnregisterSessionKeys(teids, ueips []uint32) (n int, err error) {
	err = h.apply("UnregisterSessionKeys", func() error { var e error; n, e = h.ManagerHook.UnregisterSessionKeys(teids, ueips); return e })
	return
}

var _ ManagerHook = (*checkedManager)(nil)

func cloneHandlerSession(in *HandlerSession) *HandlerSession {
	out := *in
	out.pdrRules = maps.Clone(in.pdrRules)
	out.qerRules = maps.Clone(in.qerRules)
	out.urrRules = maps.Clone(in.urrRules)
	out.PDRKeys = make(map[uint16]PDRReverseKey, len(in.PDRKeys))
	for id, key := range in.PDRKeys {
		out.PDRKeys[id] = key
	}
	out.URRIDs = append([]uint32(nil), in.URRIDs...)
	return &out
}

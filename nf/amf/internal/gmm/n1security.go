// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"errors"
	"fmt"

	gennas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	"github.com/makemytechnology/mmt-studio-core/platform/fsm"
)

// EncodeDLNASTransportN1SM wraps a 5GSM message in the 5GMM DL NAS
// TRANSPORT used for N1 SM information. The format follows the checked-in
// local TS 24.501 v19.6.2 clauses 8.2.11 and 9.11.3.9: EPD, plain inner
// security header, message type, N1-SM payload-container type, LVE payload,
// and the PDU Session ID IE.
func EncodeDLNASTransportN1SM(gsmNAS []byte, pduSessionID uint8) ([]byte, error) {
	return encodeDLNASTransportN1SM(gsmNAS, pduSessionID, nil)
}

// EncodeDLNASTransportN1SMCause wraps N1 SM information that the AMF could
// not forward and includes the specified 5GMM cause. TS 24.501 V19.6.2
// clause 5.4.5.3.2 requires the original 5GSM message, PDU Session ID and
// cause in this DL NAS TRANSPORT response.
func EncodeDLNASTransportN1SMCause(gsmNAS []byte, pduSessionID, cause5GMM uint8) ([]byte, error) {
	return encodeDLNASTransportN1SM(gsmNAS, pduSessionID, &cause5GMM)
}

func encodeDLNASTransportN1SM(gsmNAS []byte, pduSessionID uint8, cause5GMM *uint8) ([]byte, error) {
	if len(gsmNAS) == 0 {
		return nil, errors.New("gmm: empty N1 SM payload")
	}
	if len(gsmNAS) > 65535 {
		return nil, fmt.Errorf("gmm: N1 SM payload length %d exceeds LVE capacity", len(gsmNAS))
	}
	// DL NAS TRANSPORT (TS 24.501 §8.2.11) via the generated NAS codec
	// (codecs/gen/nas): payload container type = N1 SM information, the GSM
	// message as the LV-E payload container, and the PDU session ID IE (0x12).
	psi := gennas.FiveGMMCause{Value: pduSessionID}
	msg := &gennas.DLNASTransport{
		PayloadContainerType: gennas.PayloadContainerType{Type: gennas.PayloadContainerTypeN1SmInformation},
		PayloadContainer:     gennas.PayloadContainer{Value: append([]byte(nil), gsmNAS...)},
		PDUSessionID:         &psi,
	}
	if cause5GMM != nil {
		msg.Cause5GMM = &gennas.FiveGMMCause{Value: *cause5GMM}
	}
	return msg.Encode()
}

type secureDownlinkReply struct {
	Wire []byte
	Err  error
}

// DispatchSecureN1SM builds and secures one SMF-originated N1 SM message.
// The checked-in local TS 24.501 v19.6.2 clause 4.4.4.2 requires integrity
// protection of NAS signalling after a NAS security context is established;
// TS 33.501 NAS security processing is represented by WrapDownlinkSecure.
// The persistent dispatcher serialises the full DL NAS COUNT read, MAC/cipher
// generation, and increment with every other UE transition.
func (d *Dispatcher) DispatchSecureN1SM(ctx context.Context, amfUeNgapID int64, pduSessionID uint8, gsmNAS []byte) ([]byte, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	plain, err := EncodeDLNASTransportN1SM(gsmNAS, pduSessionID)
	if err != nil {
		return nil, err
	}
	return d.dispatchSecurePlainNAS(ctx, amfUeNgapID, plain)
}

// DispatchSecureN1SMCause is the cause-bearing counterpart used when the
// AMF could not forward an uplink N1 SM payload. It preserves the original
// codec bytes and applies NAS security under the next downlink COUNT.
func (d *Dispatcher) DispatchSecureN1SMCause(ctx context.Context, amfUeNgapID int64, pduSessionID, cause5GMM uint8, gsmNAS []byte) ([]byte, error) {
	if amfUeNgapID == 0 {
		return nil, errors.New("gmm: amfUeNgapID is zero")
	}
	plain, err := EncodeDLNASTransportN1SMCause(gsmNAS, pduSessionID, cause5GMM)
	if err != nil {
		return nil, err
	}
	return d.dispatchSecurePlainNAS(ctx, amfUeNgapID, plain)
}

func (d *Dispatcher) dispatchSecurePlainNAS(ctx context.Context, amfUeNgapID int64, plain []byte) ([]byte, error) {
	reply, err := d.pd.Dispatch(ctx, RecordIDFor(amfUeNgapID), fsm.Event{
		Type: internalEventSecureN1SM,
		Data: map[string]any{"plainNAS": plain},
	})
	if err != nil {
		return nil, fmt.Errorf("gmm: persist secured N1 SM downlink: %w", err)
	}
	result, ok := reply.(secureDownlinkReply)
	if !ok {
		return nil, fmt.Errorf("gmm: unexpected secured N1 SM reply %T", reply)
	}
	if result.Err != nil {
		return nil, result.Err
	}
	return result.Wire, nil
}

func (d *Dispatcher) handleSecureN1SM(u *UECtx, ev fsm.Event) fsm.Action {
	if u.State != UEStateRegistered {
		return fsm.Action{Reply: secureDownlinkReply{Err: fmt.Errorf("gmm: secure N1 SM in state %s, want REGISTERED", u.State)}}
	}
	plain := getBytes(ev.Data, "plainNAS")
	if len(plain) == 0 {
		return fsm.Action{Reply: secureDownlinkReply{Err: errors.New("gmm: secure N1 SM has empty plain NAS")}}
	}
	sec := securityCtxFromUE(u)
	wire, err := WrapDownlinkSecure(sec, SHTIntegrityCiphered, plain)
	if err != nil {
		return fsm.Action{Reply: secureDownlinkReply{Err: err}}
	}
	next := *u
	next.DLCount = u.DLCount + 1
	return fsm.Action{Next: &next, Reply: secureDownlinkReply{Wire: wire}}
}

#!/usr/bin/env python3
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
"""
Generate NAS fixture PDUs using pycrate as the reference implementation.
Writes fixtures.json — consumed by generated/pycrate_interop_test.go.

Each entry: {name, epd, msg_type, hex, pycrate_type}
The Go test loads this JSON, hands each 'hex' blob to nasgen's DecodeNASMessage,
verifies the dispatcher picks the right type, then re-encodes and confirms
byte-identity with the pycrate fixture.
"""

import json
import os
import sys

# Allow running from repo root without installing pycrate.
PYCRATE_DIR = os.path.abspath(os.path.join(
    os.path.dirname(__file__),
    "..", "..", "..", "..", "..", "mmt_studio_core", "libs", "pycrate-master",
))
sys.path.insert(0, PYCRATE_DIR)

from pycrate_mobile.TS24501_FGMM import (
    FGMMRegistrationRequest,
    FGMMRegistrationAccept,
    FGMMRegistrationComplete,
    FGMMRegistrationReject,
    FGMMAuthenticationRequest,
    FGMMAuthenticationResponse,
    FGMMAuthenticationReject,
    FGMMAuthenticationFailure,
    FGMMIdentityRequest,
    FGMMIdentityResponse,
    FGMMSecurityModeCommand,
    FGMMSecurityModeComplete,
    FGMMSecurityModeReject,
    FGMMServiceRequest,
    FGMMServiceAccept,
    FGMMServiceReject,
    FGMMStatus,
    FGMMULNASTransport,
    FGMMDLNASTransport,
    FGMMMODeregistrationRequest,
)
from pycrate_mobile.TS24501_FGSM import (
    FGSMPDUSessionEstabRequest,
    FGSMPDUSessionEstabAccept,
    FGSMPDUSessionEstabReject,
    FGSMPDUSessionReleaseRequest,
    FGSMPDUSessionReleaseCommand,
    FGSMPDUSessionReleaseComplete,
    FGSMStatus,
)
from pycrate_mobile.TS24301_EMM import (
    EMMAttachRequest,
    EMMAttachAccept,
    EMMAttachComplete,
    EMMAttachReject,
    EMMDetachRequestMO,
    EMMDetachAccept,
    EMMAuthenticationRequest,
    EMMAuthenticationResponse,
    EMMAuthenticationReject,
    EMMAuthenticationFailure,
    EMMIdentityRequest,
    EMMIdentityResponse,
    EMMSecurityModeCommand,
    EMMSecurityModeComplete,
    EMMSecurityModeReject,
    EMMStatus,
)
from pycrate_mobile.TS24301_ESM import (
    ESMActDefaultEPSBearerCtxtRequest,
    ESMActDefaultEPSBearerCtxtAccept,
    ESMActDefaultEPSBearerCtxtReject,
    ESMDeactEPSBearerCtxtRequest,
    ESMDeactEPSBearerCtxtAccept,
    ESMPDNConnectivityRequest,
    ESMPDNConnectivityReject,
    ESMStatus,
)


def to_hex(obj) -> str:
    """Binary-encode a pycrate message to lowercase hex."""
    data = obj.to_bytes()
    return data.hex()


def mk_5gmm(cls, **init):
    """Instantiate a 5GMM message with default values + user overrides."""
    m = cls(val=init) if init else cls()
    return m


def fixtures():
    """Return a list of {name, family, hex} for representative PDUs."""
    out = []

    def add(name, family, obj, epd, msg_type):
        try:
            h = to_hex(obj)
        except Exception as exc:
            print(f"[skip] {name}: {exc}", file=sys.stderr)
            return
        out.append({
            "name": name,
            "family": family,
            "epd": epd,
            "msg_type": msg_type,
            "hex": h,
        })

    # === 5GMM (EPD = 0x7E) ===
    add("RegistrationRequest", "5gmm", FGMMRegistrationRequest(), 0x7E, 0x41)
    add("RegistrationAccept", "5gmm", FGMMRegistrationAccept(), 0x7E, 0x42)
    add("RegistrationComplete", "5gmm", FGMMRegistrationComplete(), 0x7E, 0x43)
    add("RegistrationReject", "5gmm", FGMMRegistrationReject(), 0x7E, 0x44)
    add("AuthenticationRequest", "5gmm", FGMMAuthenticationRequest(), 0x7E, 0x56)
    add("AuthenticationResponse", "5gmm", FGMMAuthenticationResponse(), 0x7E, 0x57)
    add("AuthenticationReject", "5gmm", FGMMAuthenticationReject(), 0x7E, 0x58)
    add("AuthenticationFailure", "5gmm", FGMMAuthenticationFailure(), 0x7E, 0x59)
    add("IdentityRequest", "5gmm", FGMMIdentityRequest(), 0x7E, 0x5B)
    add("IdentityResponse", "5gmm", FGMMIdentityResponse(), 0x7E, 0x5C)
    add("SecurityModeCommand", "5gmm", FGMMSecurityModeCommand(), 0x7E, 0x5D)
    add("SecurityModeComplete", "5gmm", FGMMSecurityModeComplete(), 0x7E, 0x5E)
    add("SecurityModeReject", "5gmm", FGMMSecurityModeReject(), 0x7E, 0x5F)
    add("ServiceRequest", "5gmm", FGMMServiceRequest(), 0x7E, 0x4C)
    add("ServiceAccept", "5gmm", FGMMServiceAccept(), 0x7E, 0x4E)
    add("ServiceReject", "5gmm", FGMMServiceReject(), 0x7E, 0x4D)
    add("FivegmmStatus", "5gmm", FGMMStatus(), 0x7E, 0x64)
    add("ULNASTransport", "5gmm", FGMMULNASTransport(), 0x7E, 0x67)
    add("DLNASTransport", "5gmm", FGMMDLNASTransport(), 0x7E, 0x68)
    add("DeregistrationRequestUEOriginating", "5gmm", FGMMMODeregistrationRequest(), 0x7E, 0x45)

    # === 5GSM (EPD = 0x2E) ===
    add("PDUSessionEstablishmentRequest", "5gsm", FGSMPDUSessionEstabRequest(), 0x2E, 0xC1)
    add("PDUSessionEstablishmentAccept", "5gsm", FGSMPDUSessionEstabAccept(), 0x2E, 0xC2)
    add("PDUSessionEstablishmentReject", "5gsm", FGSMPDUSessionEstabReject(), 0x2E, 0xC3)
    add("PDUSessionReleaseRequest", "5gsm", FGSMPDUSessionReleaseRequest(), 0x2E, 0xD1)
    add("PDUSessionReleaseCommand", "5gsm", FGSMPDUSessionReleaseCommand(), 0x2E, 0xD3)
    add("PDUSessionReleaseComplete", "5gsm", FGSMPDUSessionReleaseComplete(), 0x2E, 0xD4)
    add("FivegsmStatus", "5gsm", FGSMStatus(), 0x2E, 0xD6)

    # === LTE EMM (PD = 0x07) ===
    add("AttachRequest", "emm", EMMAttachRequest(), 0x07, 0x41)
    add("AttachAccept", "emm", EMMAttachAccept(), 0x07, 0x42)
    add("AttachComplete", "emm", EMMAttachComplete(), 0x07, 0x43)
    add("AttachReject", "emm", EMMAttachReject(), 0x07, 0x44)
    add("DetachRequestUEOriginating", "emm", EMMDetachRequestMO(), 0x07, 0x45)
    add("DetachAccept", "emm", EMMDetachAccept(), 0x07, 0x46)
    add("AuthenticationRequestLTE", "emm", EMMAuthenticationRequest(), 0x07, 0x52)
    add("AuthenticationResponseLTE", "emm", EMMAuthenticationResponse(), 0x07, 0x53)
    add("AuthenticationRejectLTE", "emm", EMMAuthenticationReject(), 0x07, 0x54)
    add("AuthenticationFailureLTE", "emm", EMMAuthenticationFailure(), 0x07, 0x5C)
    add("IdentityRequestLTE", "emm", EMMIdentityRequest(), 0x07, 0x55)
    add("IdentityResponseLTE", "emm", EMMIdentityResponse(), 0x07, 0x56)
    add("SecurityModeCommandLTE", "emm", EMMSecurityModeCommand(), 0x07, 0x5D)
    add("SecurityModeCompleteLTE", "emm", EMMSecurityModeComplete(), 0x07, 0x5E)
    add("SecurityModeRejectLTE", "emm", EMMSecurityModeReject(), 0x07, 0x5F)
    add("EMMStatus", "emm", EMMStatus(), 0x07, 0x60)

    # === LTE ESM (PD = 0x02) ===
    add("ActivateDefaultEPSBearerContextRequest", "esm", ESMActDefaultEPSBearerCtxtRequest(), 0x02, 0xC1)
    add("ActivateDefaultEPSBearerContextAccept", "esm", ESMActDefaultEPSBearerCtxtAccept(), 0x02, 0xC2)
    add("ActivateDefaultEPSBearerContextReject", "esm", ESMActDefaultEPSBearerCtxtReject(), 0x02, 0xC3)
    add("DeactivateEPSBearerContextRequest", "esm", ESMDeactEPSBearerCtxtRequest(), 0x02, 0xCD)
    add("DeactivateEPSBearerContextAccept", "esm", ESMDeactEPSBearerCtxtAccept(), 0x02, 0xCE)
    add("PDNConnectivityRequest", "esm", ESMPDNConnectivityRequest(), 0x02, 0xD0)
    add("PDNConnectivityReject", "esm", ESMPDNConnectivityReject(), 0x02, 0xD1)
    add("ESMStatus", "esm", ESMStatus(), 0x02, 0xE8)

    return out


if __name__ == "__main__":
    fx = fixtures()
    out_path = os.path.join(os.path.dirname(__file__), "pycrate_fixtures.json")
    with open(out_path, "w") as f:
        json.dump(fx, f, indent=2)
    print(f"wrote {len(fx)} fixtures to {out_path}")

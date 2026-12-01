#!/usr/bin/env python3
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
"""
PFCP fixture generator — uses pycrate as reference to produce known-good
PDUs for every PFCP message type, then writes to pycrate_fixtures.json.

Consumed by generated/pycrate_interop_test.go.
"""

import json
import os
import sys

PYCRATE_DIR = os.path.abspath(os.path.join(
    os.path.dirname(__file__),
    "..", "..", "..", "..", "..", "mmt_studio_core", "libs", "pycrate-master",
))
sys.path.insert(0, PYCRATE_DIR)

from pycrate_mobile import TS29244_PFCP as pfcp


def to_hex(obj) -> str:
    return obj.to_bytes().hex()


def fixtures():
    out = []

    # pycrate exposes every PFCP message as e.g. PFCPHeartbeatRequest, etc.,
    # or via a PFCPMessages registry. Enumerate the ones we target.
    # pycrate uses Req/Resp suffix.
    candidates = [
        ("HeartbeatRequest",              "PFCPHeartbeatReq"),
        ("HeartbeatResponse",             "PFCPHeartbeatResp"),
        ("PFDManagementRequest",          "PFCPPFDManagementReq"),
        ("PFDManagementResponse",         "PFCPPFDManagementResp"),
        ("AssociationSetupRequest",       "PFCPAssociationSetupReq"),
        ("AssociationSetupResponse",      "PFCPAssociationSetupResp"),
        ("AssociationUpdateRequest",      "PFCPAssociationUpdateReq"),
        ("AssociationUpdateResponse",     "PFCPAssociationUpdateResp"),
        ("AssociationReleaseRequest",     "PFCPAssociationReleaseReq"),
        ("AssociationReleaseResponse",    "PFCPAssociationReleaseResp"),
        ("VersionNotSupportedResponse",   "PFCPVersionNotSupportedResp"),
        ("NodeReportRequest",             "PFCPNodeReportReq"),
        ("NodeReportResponse",            "PFCPNodeReportResp"),
        ("SessionSetDeletionRequest",     "PFCPSessionSetDeletionReq"),
        ("SessionSetDeletionResponse",    "PFCPSessionSetDeletionResp"),
        ("SessionEstablishmentRequest",   "PFCPSessionEstablishmentReq"),
        ("SessionEstablishmentResponse",  "PFCPSessionEstablishmentResp"),
        ("SessionModificationRequest",    "PFCPSessionModificationReq"),
        ("SessionModificationResponse",   "PFCPSessionModificationResp"),
        ("SessionDeletionRequest",        "PFCPSessionDeletionReq"),
        ("SessionDeletionResponse",       "PFCPSessionDeletionResp"),
        ("SessionReportRequest",          "PFCPSessionReportReq"),
        ("SessionReportResponse",         "PFCPSessionReportResp"),
    ]
    for go_name, py_name in candidates:
        cls = getattr(pfcp, py_name, None)
        if cls is None:
            print(f"[skip] {go_name}: no class {py_name}", file=sys.stderr)
            continue
        try:
            msg = cls()
            h = to_hex(msg)
        except Exception as exc:
            print(f"[skip] {go_name}: {exc}", file=sys.stderr)
            continue
        mt = None
        # Try to read the header message type.
        try:
            mt = msg.get_val()[0][0][4]
        except Exception:
            pass
        out.append({
            "name": go_name,
            "py_name": py_name,
            "message_type": mt,
            "hex": h,
        })
    return out


if __name__ == "__main__":
    fx = fixtures()
    out_path = os.path.join(os.path.dirname(__file__), "pycrate_fixtures.json")
    with open(out_path, "w") as f:
        json.dump(fx, f, indent=2)
    print(f"wrote {len(fx)} fixtures to {out_path}")

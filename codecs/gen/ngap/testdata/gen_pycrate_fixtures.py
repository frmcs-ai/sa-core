#!/usr/bin/env python3
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
"""
Generate NGAP fixture PDUs using pycrate as reference. Writes fixtures.json.

Produces minimal (empty-IE-list) encodings of the most commonly used elementary
procedures. The Go interop test decodes each hex blob via the generated v19.2.0
NGAP codec and confirms decode succeeds for every entry.
"""

import json
import os
import sys

PYCRATE_DIR = os.path.abspath(os.path.join(
    os.path.dirname(__file__),
    "..", "..", "..", "..", "..", "..",
    "mmt_studio_core", "libs", "pycrate-master",
))
sys.path.insert(0, PYCRATE_DIR)

from pycrate_asn1dir import NGAP

# Map of fixture name -> (procedure_code, pdu_variant, inner_msg_name, criticality)
# All PDUs are built with an empty protocolIEs list — minimal valid APER encoding.
FIXTURES = [
    # Class-1 (request/response/failure) procedures
    ("NGSetupRequest",                   21, "initiatingMessage",    "NGSetupRequest",                   "reject"),
    ("NGSetupResponse",                  21, "successfulOutcome",    "NGSetupResponse",                  "reject"),
    ("NGSetupFailure",                   21, "unsuccessfulOutcome",  "NGSetupFailure",                   "reject"),
    ("AMFConfigurationUpdate",            0, "initiatingMessage",    "AMFConfigurationUpdate",           "reject"),
    ("AMFConfigurationUpdateAcknowledge", 0, "successfulOutcome",    "AMFConfigurationUpdateAcknowledge","reject"),
    ("AMFConfigurationUpdateFailure",     0, "unsuccessfulOutcome",  "AMFConfigurationUpdateFailure",    "reject"),
    ("RANConfigurationUpdate",           35, "initiatingMessage",    "RANConfigurationUpdate",           "reject"),
    ("RANConfigurationUpdateAcknowledge",35, "successfulOutcome",    "RANConfigurationUpdateAcknowledge","reject"),
    ("InitialContextSetupRequest",       14, "initiatingMessage",    "InitialContextSetupRequest",       "reject"),
    ("InitialContextSetupResponse",      14, "successfulOutcome",    "InitialContextSetupResponse",      "reject"),
    ("InitialContextSetupFailure",       14, "unsuccessfulOutcome",  "InitialContextSetupFailure",       "reject"),
    ("PDUSessionResourceSetupRequest",   29, "initiatingMessage",    "PDUSessionResourceSetupRequest",   "reject"),
    ("PDUSessionResourceSetupResponse",  29, "successfulOutcome",    "PDUSessionResourceSetupResponse",  "reject"),
    ("PDUSessionResourceModifyRequest",  27, "initiatingMessage",    "PDUSessionResourceModifyRequest",  "reject"),
    ("PDUSessionResourceModifyResponse", 27, "successfulOutcome",    "PDUSessionResourceModifyResponse", "reject"),
    ("PDUSessionResourceReleaseCommand", 28, "initiatingMessage",    "PDUSessionResourceReleaseCommand", "reject"),
    ("PDUSessionResourceReleaseResponse",28, "successfulOutcome",    "PDUSessionResourceReleaseResponse","reject"),
    ("UEContextReleaseCommand",          41, "initiatingMessage",    "UEContextReleaseCommand",          "reject"),
    ("UEContextReleaseComplete",         41, "successfulOutcome",    "UEContextReleaseComplete",         "reject"),
    ("UEContextModificationRequest",     40, "initiatingMessage",    "UEContextModificationRequest",     "reject"),
    ("UEContextModificationResponse",    40, "successfulOutcome",    "UEContextModificationResponse",    "reject"),
    ("HandoverRequest",                   1, "initiatingMessage",    "HandoverRequest",                  "reject"),
    ("HandoverRequestAcknowledge",        1, "successfulOutcome",    "HandoverRequestAcknowledge",       "reject"),
    ("HandoverFailure",                   1, "unsuccessfulOutcome",  "HandoverFailure",                  "reject"),
    ("PathSwitchRequest",                25, "initiatingMessage",    "PathSwitchRequest",                "reject"),
    ("PathSwitchRequestAcknowledge",     25, "successfulOutcome",    "PathSwitchRequestAcknowledge",     "reject"),

    # Class-2 (request-only / notify-only) procedures
    ("InitialUEMessage",                 15, "initiatingMessage",    "InitialUEMessage",                 "ignore"),
    ("DownlinkNASTransport",              4, "initiatingMessage",    "DownlinkNASTransport",             "ignore"),
    ("UplinkNASTransport",               46, "initiatingMessage",    "UplinkNASTransport",               "ignore"),
    ("NASNonDeliveryIndication",         19, "initiatingMessage",    "NASNonDeliveryIndication",         "ignore"),
    ("UEContextReleaseRequest",          42, "initiatingMessage",    "UEContextReleaseRequest",          "ignore"),
    ("Paging",                           24, "initiatingMessage",    "Paging",                           "ignore"),
    ("ErrorIndication",                  11, "initiatingMessage",    "ErrorIndication",                  "ignore"),
    ("HandoverNotify",                    2, "initiatingMessage",    "HandoverNotify",                   "ignore"),
    ("HandoverCancel",                    0, "initiatingMessage",    "HandoverCancel",                   "reject"),
    ("UERadioCapabilityInfoIndication", 44, "initiatingMessage",    "UERadioCapabilityInfoIndication",  "ignore"),
    ("AMFStatusIndication",               5, "initiatingMessage",    "AMFStatusIndication",              "ignore"),
    ("PDUSessionResourceNotify",         30, "initiatingMessage",    "PDUSessionResourceNotify",         "ignore"),
    ("CellTrafficTrace",                  7, "initiatingMessage",    "CellTrafficTrace",                 "ignore"),
    ("LocationReportingControl",         37, "initiatingMessage",    "LocationReportingControl",         "ignore"),
    ("LocationReportingFailureIndication",38,"initiatingMessage",    "LocationReportingFailureIndication","ignore"),
    ("LocationReport",                   39, "initiatingMessage",    "LocationReport",                   "ignore"),
    ("WriteReplaceWarningRequest",       45, "initiatingMessage",    "WriteReplaceWarningRequest",       "reject"),
    ("WriteReplaceWarningResponse",      45, "successfulOutcome",    "WriteReplaceWarningResponse",      "reject"),
    ("PWSCancelRequest",                 32, "initiatingMessage",    "PWSCancelRequest",                 "reject"),
    ("PWSCancelResponse",                32, "successfulOutcome",    "PWSCancelResponse",                "reject"),
]


def build_pdu(proc_code: int, variant: str, msg_name: str, criticality: str):
    pdu = NGAP.NGAP_PDU_Descriptions.NGAP_PDU
    val = (variant, {
        "procedureCode": proc_code,
        "criticality": criticality,
        "value": (msg_name, {"protocolIEs": []}),
    })
    pdu.set_val(val)
    return pdu.to_aper()


def main():
    out = []
    for name, proc, variant, msg_name, criticality in FIXTURES:
        try:
            b = build_pdu(proc, variant, msg_name, criticality)
        except Exception as exc:
            print(f"[skip] {name}: {exc}", file=sys.stderr)
            continue
        out.append({
            "name": name,
            "procedure_code": proc,
            "variant": variant,
            "message_name": msg_name,
            "criticality": criticality,
            "hex": b.hex(),
        })

    path = os.path.join(os.path.dirname(__file__), "pycrate_fixtures.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {len(out)} fixtures to {path}")


if __name__ == "__main__":
    main()

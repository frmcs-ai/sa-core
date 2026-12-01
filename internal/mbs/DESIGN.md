# 5MBS group communications — status

5G Multicast/Broadcast Services (TS 23.247) is the efficient delivery
method for FRMCS group communications: one shared transmission reaches
every UE in a group/area instead of N unicast copies (REC-to-all-trains,
area voice, live CCTV to a control room).

## What this package provides (spec-grounded, tested)

- **TMGI allocation** (`tmgi.go`, `allocator.go`) — Temporary Mobile
  Group Identity per TS 23.003 §15.2: a 3-octet MBMS Service ID scoped
  to a PLMN, encoded to its 6-octet wire form (BCD PLMN per TS 24.008
  §10.5.1.13). The `Allocator` is the MB-SMF's TMGI authority
  (TS 23.247 §7.1.1.2): allocate / release / forward-scan reuse, plus
  `Reserve` to rebuild the in-use set from persisted sessions on
  recovery (stateless-NF invariant — the same pattern the SMF ULCL and
  AMF contexts use).

- **MBS session context** (`session.go`) — the MB-SMF session model
  (TS 23.247 §7.1): TMGI, MBS Session ID, service-area scope, the
  shared QoS flow's 5QI (group voice uses the MC 5QIs, e.g. 65), the
  create → configure → active → release lifecycle with guarded
  transitions, and an optional SSM source. It is a plain value so the
  MB-SMF persists it to the UDSF.

## Remaining integration (gated, not yet wired)

The data-plane-independent core above is complete; the following bind
to it and are the remaining 5MBS work:

1. **Nmbsmf SBI surface** — TS 29.532 `MBSSession` create/update/
   release + `Nmbsmf_MBSSession` TMGI allocation, as a standalone
   MB-SMF NF (`nf/mbsmf` + `cmd/mbsmf`) or collocated in the SMF
   (TS 23.247 §5.1 allows either). No `codecs/gen/sbi` MBS model
   exists yet — needs a TS29532 YAML + `make gen-sbi`.

2. **NGAP MBS Session Resource Setup** — the RAN-side shared delivery
   (TS 38.413 §9.2.x). `codecs/gen/ngap` has the MBS *constants*
   (`MaxnoofMBSSessions`, …) but not the MBS IE structures — needs the
   ASN.1 regen (`make gen-ngap`) with the MBS definitions enabled.

3. **MB-UPF shared delivery** — the multicast/broadcast N6mb ingress
   and the shared N3mb tunnel (TS 23.247 §5.1). The unicast UPF
   dataplane (`nf/upf`) has no multicast FAR/PDR model yet.

4. **AF/MB-SMF group-session request** — the MC application (VAS)
   requesting an MBS session for a group call and mapping the TMGI
   into the group-call announcement (TS 23.289 / TS 23.247 §7.2).

Until 1–4 land, FRMCS group calls fan out as unicast per participant
(the committed VAS + AF MC-QoS path); each unicast leg still gets the
correct MC 5QI/ARP, so the group works — just without the radio
efficiency of a shared MBS bearer.

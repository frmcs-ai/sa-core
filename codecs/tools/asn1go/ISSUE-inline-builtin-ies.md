# asn1go bug: IEs whose TYPE is an inline builtin are silently dropped

**Severity: high** — it silently omits *mandatory* IEs from generated
protocol messages, so affected procedures encode as spec-invalid PDUs
with no compile-time or runtime error. Found while implementing NAS
Reroute (TS 38.413 §8.6).

## The bug

`pkg/codegen/objectset.go`, in the loop that builds the `…IEsValue`
alternatives (~L157-174):

```go
typeName := ""
switch t := of.Type.(type) {
case ast.TypeReference:      // <-- ONLY named type references
    typeName = t.TypeName
}
if typeName == "" {
    continue                 // <-- inline builtins fall here and VANISH
}
```

An IE declared with a *named* type (`TYPE RAN-UE-NGAP-ID`) is emitted.
An IE declared with an *inline builtin* (`TYPE OCTET STRING`) hits the
`default` of that switch, leaves `typeName` empty, and is `continue`d —
dropped from the struct, from `APERAlternativeForID`, and from the
`Present*` constants. Nothing warns.

## Proof

`NGAP-PDU-Contents.asn:5489` declares, correctly:

```asn1
{ ID id-NGAP-Message  CRITICALITY reject  TYPE OCTET STRING  PRESENCE mandatory }
```

Generated `RerouteNASRequestIEsValue` contains `RANUENGAPID`,
`AMFUENGAPID`, `AMFSetID`, `AllowedNSSAI`,
`SourceToTargetAMFInformationReroute`, `PartiallyAllowedNSSAI` — and
**no `NGAPMessage` field**. `APERAlternativeForID` has no
`IdNGAPMessage` case, and no `type NGAPMessage` is emitted; only the
bare constant `IdNGAPMessage = 42` survives (plus a self-referential
alias `IdNGAPMessage = IdNGAPMessage` at `ngap_pdu_contents.go:5613`,
which is the generator's fingerprint for "id emitted, type not").

NGAP-Message *is* the original `InitialUEMessage` being rerouted, so
REROUTE NAS REQUEST cannot be built at all: the gNB would receive a
reroute instruction carrying nothing to reroute.

## Blast radius — this is not one IE

31 IE declarations in `NGAP-PDU-Contents.asn` use inline builtin types
(`TYPE OCTET STRING` / `INTEGER` / `BIT STRING`), including every
`…Transfer` IE (`id-*SessionReleaseCommandTransfer`,
`id-BroadcastTransport*Transfer`, `id-CommandFailureTransfer`, …) and
`id-AIoT-CorrelationIdentifier`. Each should be audited against its
generated struct — the same silent drop applies. Other ASN.1 modules
(S1AP) need the same sweep.

## The fix

In that loop, handle the non-reference case instead of skipping it:

1. **Name the alternative from the IE id**, not the type — an inline
   builtin has no type name to borrow. `id-NGAP-Message` →
   `NGAPMessage`, which is exactly the name the `Id*` constant already
   uses, so `APERAlternativeForID` stays consistent
   (`case IdNGAPMessage: return …PresentNGAPMessage`).
2. **Emit the builtin's Go type** using the mapping that already exists
   in `pkg/codegen/generator.go` (`ast.OctetStringType → []byte`,
   `ast.BitStringType → runtime.BitString`, `IntegerType → int64`), so
   the field becomes `NGAPMessage *[]byte` with the right APER tag.
3. Keep `seen[]` de-duplication keyed on the chosen name.

## Validation required before landing

Regenerating touches many IEs across NGAP, so byte-exactness must be
proven, not assumed:

- diff the regenerated tree and confirm the ONLY additions are
  previously-dropped IEs (no field reordering — APER is positional, so
  reordering silently breaks the wire format);
- byte-equality check against pycrate for a corpus of encoded PDUs (the
  established recipe used for the E3/dApps codec work);
- re-run the live 8/8 gnb-tester regression, which exercises real NGAP
  against the AMF.

## Status — CORRECTED DIAGNOSIS (2026-08-15, verified with a real build)

The codegen fix above was implemented, **compiled, and regenerated** with
a local Go toolchain. Result: **the regenerated NGAP is byte-identical to
the baseline** (`diff -r` → 0 added, 0 removed across all 6 files). So the
codegen change is a **no-op**, and the diagnosis in this document was
INCOMPLETE.

**The gap is deeper than codegen.** `objectset.go` reads
`ObjectEntry.Fields["&Value"].Type`; for an IE declared with an inline
builtin that field is **nil**, not an `ast.OctetStringType`. So codegen
never had a type to emit — it was skipping nil, not skipping a builtin.
The inline builtin is lost earlier, in the **parser / WITH SYNTAX
mapping** that populates `ast.ObjectField.Type` (pkg/resolver
`BuildObjectSets` consumes what the parser produced).

**Therefore the real fix is in the parser**: when a WITH SYNTAX `TYPE`
slot holds an inline type rather than a type reference, parse and attach
it to `ObjectField.Type`. The codegen change committed here is still
correct and necessary — it is what consumes the type once the parser
supplies it — but alone it changes nothing.

What IS verified now:
- generator builds clean (`go build ./...`, exit 0);
- regeneration runs clean (exit 0, 6/6 modules);
- output is byte-identical to baseline, i.e. **zero regression risk**;
- one real bug was found and fixed along the way: the first cut crashed
  `NGAP-IEs` with "expected type, found '}'" by emitting a field with an
  empty type for entries whose value type is nil — caught only because
  the regeneration was actually run.

Next step: parser-level fix, then re-run this same regenerate-and-diff —
at which point the diff SHOULD show the previously-missing IEs appearing
(and nothing reordered).

## Attempt 3 (2026-08-15): parser fix — ALSO a no-op. Still unsolved.

`parseObjectBody` (pkg/parser/parser.go) was the obvious culprit: its
switch handled TOKEN_TYPE_REF / TOKEN_IDENTIFIER / TOKEN_NUMBER, and an
inline builtin ("TYPE OCTET STRING") fell to `default:` which consumed
only the `OCTET` keyword — leaving `STRING` to be misread as the next
literal label and `f.Type` nil. Added a case for TOKEN_OCTET / TOKEN_BIT
/ TOKEN_INTEGER / TOKEN_BOOLEAN calling `p.parseType()`.

Builds clean (exit 0). Regenerates clean (exit 0, 6/6). **Diff vs
baseline: 0 added / 0 removed — still byte-identical.** `NGAPMessage`
still appears only as the bare constant. So `parseObjectBody` is
apparently NOT the code path that parses NGAP-PROTOCOL-IES object-set
entries, or something downstream discards the type.

### Precise next lead (do this first)

Do NOT patch blind again — three speculative fixes have now been no-ops.
Instrument instead:

1. Add a temporary print in `parseObjectBody` on entry (label + token
   kind) and confirm whether it is even called for
   `RerouteNASRequest-IEs`. If it is not, find the function that parses
   `NGAP-PROTOCOL-IES ::= { {X-IEs} }` object-set bodies — note line
   ~1190 handles object *references* (`{"_ref": ...}`), which suggests
   entries may be resolved via a reference/registry path rather than
   parsed inline.
2. Then print `ObjectEntry.Fields["&Value"].Type` for the
   RerouteNASRequest entries in `BuildObjectSets` to see exactly where
   the type becomes nil.

Only patch once a print proves which layer drops it.

### What IS verified and safe

All three attempts leave generated output byte-identical to baseline, so
nothing on this branch can regress the wire format. The codegen change
(consume an inline builtin once supplied) and the parser change (parse
it) are both plausibly necessary but neither is proven to fire.

## Attempt 4 (2026-08-15): INSTRUMENTED — parser fix CONFIRMED WORKING

Added `ASN1GO_DEBUG_IE=1` tracing to `parseObjectBody` (kept in tree,
env-gated, zero cost when unset). Running it over NGAP-PDU-Contents:

```
parseObjectBody calls : 3272
label="TYPE" entries  : 818
label="TYPE" with typeNil=true : 0     <-- ZERO
```

**The parser fix works.** Every one of the 818 `TYPE` slots now carries a
parsed type, including the inline `OCTET STRING` ones that were nil
before. So the earlier hypothesis was right and the fix is real — it just
is not sufficient on its own, because the regenerated output is STILL
byte-identical.

### Therefore the remaining drop is DOWNSTREAM of the parser

The type reaches `ast.ObjectField.Type`, keyed by the literal label
`"TYPE"`. Codegen reads `e.Fields[valueField]` where `valueField` is the
CLASS FIELD name (`"&Value"`), not the literal. The translation from
literal label -> class field happens in the resolver
(`BuildObjectSets`, via the class WITH SYNTAX). So the type is almost
certainly lost in that mapping: entries are stored under `"TYPE"` but
looked up under `"&Value"`, and whatever populates `"&Value"` either
copies only TypeReference-shaped fields or skips this entry.

### Next step (one print, then fix)

In `BuildObjectSets`, right after the literal->field mapping, print:
`fieldName`, `Type == nil`, and the entry's `&id`. Compare an
`OCTET STRING` IE (id-NGAP-Message) against a named-type IE
(id-RAN-UE-NGAP-ID). The named one will have `&Value` populated; the
builtin one will not — and that line IS the bug.

Everything so far remains byte-identical to baseline, so the branch is
still zero-risk.

## RESOLVED (2026-08-15) — fix landed, 32 IEs recovered, consumer live

The instrumentation above pointed at the right layer. The full fix is two
changes, both needed, neither sufficient alone:

1. **parser** (`pkg/parser/parser.go`) — `parseObjectBody`'s switch had no
   case for an inline builtin, so `TYPE OCTET STRING` fell to `default:`,
   which consumed only `OCTET` and left `f.Type` nil (with `STRING`
   misread as the next literal label). Added
   `case TOKEN_OCTET, TOKEN_BIT, TOKEN_INTEGER, TOKEN_BOOLEAN:
   f.Type = p.parseType()`.
2. **codegen** (`pkg/codegen/objectset.go`) — the alternatives loop named
   each alternative from its *type name*, which an inline builtin does not
   have. `altByName` gained a `Builtin ast.Type`; alternatives now take
   their **name from the IE id** (`&id` → `entryIDName`) and their **Go
   type from the builtin** (`builtinGoType`), with a nil-Type guard so a
   genuinely absent type no longer emits a field with an empty type (that
   was the "expected type, found '}'" crash in NGAP-IEs).

### Result

- **32 previously-dropped IEs now generate**, including
  `NGAPMessage *[]byte` on `RerouteNASRequestIEsValue` and its
  `APERAlternativeForID` case.
- **No field reordering** — the diff is additions only, which matters
  because APER is positional.
- Generator builds clean, regeneration clean (6/6 modules), codec
  `go build` + `go vet` clean.

### Consumer

`nf/amf/internal/ngap/reroute.go` implements NAS Reroute on top of it.
`TestBuildRerouteNASRequestRoundTrip` encodes a REROUTE NAS REQUEST and
decodes it back, asserting the original InitialUEMessage bytes survive —
that test fails outright without this fix, so it is the standing
regression guard for this bug.

### Still open before merging to main

- byte-equality check against pycrate for a corpus of encoded PDUs;
- live 8/8 gnb-tester regression (needs a cluster; torn down at the time).

Both are validation of already-generated output, not of the fix's design.

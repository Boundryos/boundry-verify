"""An exported chain, read in a DECLARED order.

Reads `boundry-kernel-export/1`, as the evaluation kit's
records carry it: the format integrators are given. Each
envelope arrives as its **canonical payload bytes** plus the signature over
them, so a record's identity here is the same digest the records themselves
cite — `sha256` of those bytes — and nothing has to be re-serialised to be
compared.

⚠⚠ **TWO THINGS THE EXPORT DOES NOT CARRY, BOTH MEASURED BEFORE THIS MODULE WAS
WRITTEN**:

1. **An attested global order SINCE `ONE ORDER`, and not before it.**
   The authority ladder decides on a global position — a verdict's sealed
   `chain_position`, a grant's `valid_from_chain_position`, a declaration's
   `effective_chain_position`, the content binding's two positions.

   ⚠⚠ **THIS PARAGRAPH USED TO SAY `envelope_chain` HAD NO `ledger_ordinal`
   COLUMN AND THAT "NOTHING BINDS THE SEQUENCE". A LATER KERNEL MADE BOTH FALSE**:
   `envelope_chain.ledger_ordinal` is stamped
   at emit under a UNIQUE index, so a record now carries its own place in the
   one global order. `prev_envelope_hash` is still absent, and an envelope's
   `position` is still unique per **request** only.

   So the honest statement is per EXPORT rather than per kernel: when **every**
   record carries an ordinal this reader sorts by it and says
   `ORDER_FROM_LEDGER_ORDINAL`; when any record does not — a chain reaching back
   across the ordinal migration, where history's ordinals are `NULL` — it takes the
   sequence it was given and says `ORDER_FROM_EXPORT_SEQUENCE`. **The fallback is
   not dead code and must not be removed:** a pre-ordinal chain is exactly the case
   it exists for.

   Either way the answer travels with the sentence that says how good it is, in
   `order_provenance`, which every result built on it carries. ***A CALLER CANNOT
   GET THE ORDER WITHOUT THE SENTENCE THAT SAYS HOW GOOD IT IS*** — and that is
   why this correction is to the PROSE and not to the reader: the reader already
   read the ordinal and already named it.
2. **No authority records.** A kit export is scoped to ONE request and carries
   the compiler pipeline's kinds. A chain's `compiler.tool_exchange_sealed`,
   `compiler.policy_verdict`, `compiler.policy_declaration`,
   `compiler.authority_grant` and `compiler.authority_revocation` records are
   not in it. An export missing them cannot answer "was this act authorised?",
   and this reader says so by kind rather than guessing: see
   `ExportedChain.missing_kinds`.

**Standard library only, and nothing from the kernel.**
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .canonical_form import canonical_bytes, content_hash
from .ed25519 import verify as ed25519_verify
from .keys import KeyDirectory

__all__ = ["ExportedChain", "ExportedRecord", "ExportRefused", "read_export",
           "read_envelopes", "ORDER_FROM_EXPORT_SEQUENCE",
           "ORDER_FROM_LEDGER_ORDINAL",
           "ORDER_FROM_LEDGER_ORDINAL_AFTER_BOUNDARY",
           "ORDER_UNATTESTED", "ORDER_DISAGREES", "ORDINAL_GAP",
           "SIGNATURE_INVALID", "KEY_DISAGREES", "UNSIGNED",
           "DUPLICATE_RECORD",
           "EXPORT_FORMAT", "AUTHORITY_KINDS",
           "TOOL_KIND", "VERDICT_KIND", "DECLARATION_KIND", "GRANT_KIND",
           "REVOCATION_KIND", "MATERIALISED_KIND", "MODEL_EXCHANGE_KIND",
           "BOUNDARY_RECORD_KIND", "BOUNDARY_FIELDS"]

EXPORT_FORMAT = "boundry-kernel-export/1"

#: ⚠ The kinds named as LITERALS because this package may not import the kernel
#: that defines them. They are the specification's spellings, and
#: a vector asserts each one is present in a real kernel export or named absent.
TOOL_KIND = "compiler.tool_exchange_sealed"
VERDICT_KIND = "compiler.policy_verdict"
DECLARATION_KIND = "compiler.policy_declaration"
GRANT_KIND = "compiler.authority_grant"
REVOCATION_KIND = "compiler.authority_revocation"
#: ⚠ The rule-admission record (re-spelled here, not imported; a divergence is a finding).
ADMISSION_KIND = "compiler.rule_admission"
MATERIALISED_KIND = "compiler.output_materialised"
CONTROL_KIND = "compiler.check_predicate_evaluated"
#: ⚠ the kind that names the model in play, so the model limb's second
#: arm is decidable from the record rather than from something handed over.
MODEL_EXCHANGE_KIND = "compiler.model_exchange_sealed"
#: ⚠⚠ the record by which a deployment's REGIME BOUNDARIES travel with
#: its chain — the ordinal from which approvals seal their own position, and the
#: ordinal from which the ledger stamps ordinals. **This is the only way a `/1`
#: export can carry either**: `/1` has no manifest and no document-level
#: signature, so a header field there is a claim nothing covers, and until this
#: record existed every act on every position-sealing chain read `UNREACHABLE`
#: to a kit reader.
BOUNDARY_RECORD_KIND = "compiler.regime_boundary_recorded"
#: The two fields such a record may state, in the store's own spelling — so the
#: record and the `/2` manifest's `boundaries` block compare like with like.
BOUNDARY_FIELDS: tuple[str, ...] = ("approval_identity_boundary",
                                    "ledger_ordinal_boundary")

#: Every kind the authorisation ladder needs to reach a decision at all.
AUTHORITY_KINDS = (TOOL_KIND, VERDICT_KIND, DECLARATION_KIND, GRANT_KIND)

#: ⚠ this sentence is REPORTED TO A READER, so it had to stop
#: saying "the chain carries no global ordinal" — the kernel gave `envelope_chain` a
#: stamped `ledger_ordinal`. What makes an order unattested is now a fact about
#: THIS EXPORT (a record that carries no ordinal), not about the kernel.
ORDER_FROM_EXPORT_SEQUENCE = (
    "the order is the EXPORT'S OWN SEQUENCE and no record attests it: at least "
    "one record carries no ledger_ordinal, so this reader cannot sort by the "
    "one the kernel stamps (ONE ORDER, K23) and falls back to the order it was "
    "given; an envelope's position is unique per request only and there is no "
    "prev_envelope_hash — so a re-ordered export cannot be told from a "
    "faithful one, and every position-dependent result is relative to this "
    "sequence")
ORDER_FROM_LEDGER_ORDINAL = (
    "the order is each record's own attested ledger_ordinal, read from the "
    "record and not from the export's sequence")
#: ⚠⚠ **THE THIRD VALUE** — an export reaching back past the
#: boundary where the kernel began stamping ordinals. The records before
#: it carry none and keep the sequence they were given; the records after it are
#: sorted by their own ordinal. Collapsing this into `ORDER_FROM_EXPORT_SEQUENCE`
#: threw away the attestation the later records DO carry, and reported a whole
#: chain as unattested because its oldest records predate the stamp.
ORDER_FROM_LEDGER_ORDINAL_AFTER_BOUNDARY = (
    "the order is each record's own attested ledger_ordinal for every record "
    "that carries one, and the export's own sequence for the records before "
    "the boundary where the stamping began; results that depend only on the "
    "attested part are as good as the ordinal, and results spanning the "
    "boundary are relative to the sequence")
#: ⚠ Findings about the ORDER itself, reported and never silently absorbed.
ORDER_UNATTESTED = "ORDER-UNATTESTED"
ORDER_DISAGREES = "ORDER-DISAGREES"
#: ⚠⚠ A GAP in the attested ordinals is positive evidence that **a record is
#: missing** — the kernel stamps them contiguously, so a hole is not a
#: curiosity but a named absence. It is what stops this reader calling an
#: export complete, and so what stops an absent record refusing an act.
ORDINAL_GAP = "ORDINAL-GAP"
SIGNATURE_INVALID = "SIGNATURE-INVALID"
#: ⚠⚠ the specification: when an export key differs from the directory handed to
#: this reader, **the directory wins** and the disagreement is reported naming
#: the era. The specification: *KEY-DISAGREES leads* — and it leads because it
#: EXPLAINS the others. Six records of one era failing is one wrong key, not
#: six forgeries, and reporting it as six would bury the one fact that matters.
KEY_DISAGREES = "KEY-DISAGREES"
#: ⚠⚠ **A RECORD THAT CARRIES NO SIGNATURE IS NOT A RECORD WHOSE SIGNATURE
#: FAILED.** `signature_verified` is a tri-state for exactly this reason, and
#: a finding that said `SIGNATURE-INVALID` for both blamed a forgery where the
#: truth was an omission.
UNSIGNED = "UNSIGNED"
#: ⚠ Two records with the SAME canonical bytes are one record carried twice.
#: the specification keeps a duplicate execution AUTHORISED and reports it; the
#: same is owed for an approval, because deduplicating one silently is what
#: once made a re-approval invisible.
DUPLICATE_RECORD = "DUPLICATE-RECORD"


class ExportRefused(Exception):
    """An export this reader will not read. ⚠ Never a repair, never a skip."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ExportedRecord:
    """One envelope as the export carries it, and what reading it established.

    ⚠ `signature_verified` is a TRI-STATE and not a bool: `True` verified,
    `False` refuted, `None` no key was available — absence of evidence is its
    own state, the reasoning the specification used to add `REFUTED` beside
    `UNATTESTED` one ladder over.
    """

    envelope_kind: str
    payload: Mapping[str, Any]
    #: `sha256` of the canonical payload bytes — the digest the records cite
    digest: str
    #: the index in the order THIS READER WAS GIVEN (see the module note)
    order_index: int
    #: the envelope's own per-REQUEST position, as exported
    request_position: int | None
    request_id: str | None
    signature_verified: bool | None
    #: ⚠ the era whose key was asked for — needed to tell a wrong KEY from a
    #: tampered RECORD, which are different findings
    envelope_era: str | None = None
    envelope_id: str | None = None
    detail: str = ""

    @property
    def record(self) -> str | None:
        """The tool-exchange record kind: `proposal`, `execution`, `approval`."""
        value = self.payload.get("record")
        return value if isinstance(value, str) else None


@dataclass(frozen=True)
class ExportedChain:
    """Every record of an export, in the order given, with that order's story."""

    records: tuple[ExportedRecord, ...]
    order_provenance: str
    #: ⚠ what this reader found about the ORDER — `ORDER-UNATTESTED`
    #: when no record attests it, `ORDER-DISAGREES:ordinal=N` when the attested
    #: order and the export's listing part company, naming the ordinal that moved.
    order_findings: tuple[str, ...] = field(default_factory=tuple)
    #: the export's own declared scope, when it names one (a kit export is one request)
    scoped_to_request: str | None = None
    unverified: tuple[str, ...] = field(default_factory=tuple)
    #: ⚠⚠ the ordinal from which approvals seal their own
    #: position, **as the export stated it**. Carried on the chain so a caller
    #: of `assess_chain` need not know the concept exists: the `/2` reader puts
    #: it here and the re-evaluation reads it from here. A `/1` export states
    #: none and leaves this `None`, which is the honest answer for a document
    #: whose producer never recorded a boundary.
    #:
    #: ⚠ **LAST, and that is a rule now**: `Agreement.findings`
    #: went in the middle of its dataclass one limb ago and silently re-bound
    #: every positional caller.
    approval_identity_boundary: int | None = None
    #: ⚠⚠ the ordinal from which the ledger stamps `ledger_ordinal`, as
    #: a **signed record on the chain** says it. Read here beside its neighbour
    #: so a caller holds both facts about the regime it is reading under; what it
    #: does NOT do is decide the order — `order_provenance` stays DERIVED from
    #: the ordinals the records carry, and this field tells a
    #: reader why records before it carry none.
    #: ⚠ LAST, so every existing construction keeps its meaning.
    ledger_ordinal_boundary: int | None = None
    #: ⚠ what the reading FOUND about the boundaries — a record
    #: disagreeing with the `/2` document's header, or two records disagreeing
    #: with each other. **It changes no outcome**, which is exactly why it needs
    #: somewhere to be said. ⚠ LAST, so every existing construction keeps its meaning.
    boundary_findings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def complete(self) -> bool:
        """⚠⚠ Whether this export can be read as the WHOLE of what happened.

        Only then may an absent record refuse an act (`ACT-VERDICT-ABSENT`, *complete export only*). Two things can deny it,
        and both are facts about the export rather than judgements: a GAP in the
        attested ordinals proves a record is missing, and a record no key
        verifies means the reader cannot vouch for what it is holding.

        ⚠ An export with no attested ordinals at all is NOT complete: nothing in
        it says it is whole, and an absent verdict there must not refuse an act.
        """
        if self.unverified:
            return False
        if any(f.startswith(ORDINAL_GAP) for f in self.order_findings):
            return False
        return self.order_provenance == ORDER_FROM_LEDGER_ORDINAL

    @property
    def key_disagreements(self) -> tuple[str, ...]:
        """Every era in which **nothing** verifies — the key, not the records.

        ⚠ the specification. An era whose every record fails is
        a key this reader was handed wrongly; an era where some fail and some
        verify is a record that was altered. Measured on the blind round:
        `case_008` fails 6 of 6 in `era-1` (one wrong key) and `case_003` fails
        1 of 6 (one altered record).
        """
        eras: dict[str, list[bool]] = {}
        for r in self.records:
            if r.envelope_era is None:
                continue
            eras.setdefault(r.envelope_era, []).append(
                r.signature_verified is True)
        return tuple(sorted(era for era, seen in eras.items()
                            if seen and not any(seen)))

    @property
    def record_findings(self) -> tuple[str, ...]:
        """What this reader cannot vouch for: the wrong keys, then the records.

        ⚠ A record inside an era that disagrees is NOT named again — the era
        already accounts for it, and naming both would report one fault twice.
        """
        bad_eras = set(self.key_disagreements)
        out = [f"{KEY_DISAGREES}:era={era}" for era in self.key_disagreements]
        for r in self.records:
            if r.signature_verified is True or r.envelope_era in bad_eras:
                continue
            #: ⚠ `False` is a signature that was CHECKED and failed; `None` is a
            #: record that carries none (or an era with no key). Two findings.
            code = SIGNATURE_INVALID if r.signature_verified is False else UNSIGNED
            out.append(f"{code}:position={r.order_index}")
        #: ⚠⚠ Every record carried twice, named with BOTH its positions — the
        #: report this reader owes whenever it treats two rows as one.
        first: dict[str, int] = {}
        for r in self.records:
            if r.digest in first:
                out.append(f"{DUPLICATE_RECORD}:{r.record or r.envelope_kind}"
                           f"@position={r.order_index}"
                           f"=position={first[r.digest]}")
            else:
                first[r.digest] = r.order_index
        return tuple(out)

    def of_kind(self, *kinds: str) -> tuple[ExportedRecord, ...]:
        return tuple(r for r in self.records if r.envelope_kind in kinds)

    def by_digest(self, digest: str) -> ExportedRecord | None:
        for r in self.records:
            if r.digest == digest:
                return r
        return None

    @property
    def missing_kinds(self) -> tuple[str, ...]:
        """Which kinds the ladder needs that this export does not carry.

        ⚠ **A KIND'S ABSENCE IS A FACT ABOUT THE EXPORT, NOT ABOUT THE ACT.**
        It is why an act is reported `UNREACHABLE` and never `UNAUTHORISED`.
        """
        present = {r.envelope_kind for r in self.records}
        return tuple(k for k in AUTHORITY_KINDS if k not in present)


def _verify(record_bytes: bytes, signature: bytes | None, era: Any,
            directory: KeyDirectory | None) -> tuple[bool | None, str]:
    if signature is None:
        return None, "the export carries no signature for this record"
    if directory is None:
        return None, "no key directory was supplied, so no signature was checked"
    try:
        key = directory.resolve(str(era)).public_key
    except Exception:
        return None, "the key directory does not resolve this record's era"
    try:
        return bool(ed25519_verify(key, record_bytes, signature)), ""
    except Exception:
        return False, "the signature is not readable as Ed25519 over these bytes"


def read_envelopes(envelopes: Iterable[Mapping[str, Any]], *,
                   directory: KeyDirectory | None = None,
                   scoped_to_request: str | None = None) -> ExportedChain:
    """Read an export's `envelopes` list, in the order given (or by ordinal)."""
    docs = list(envelopes)
    #: ⚠ **THE ORDINALS ARE NARROWED TO `int` BEFORE THEY ORDER ANYTHING**, and
    #: the pairs are built typed. `mypy` refused the earlier form (`exp032`), and
    #: it was right to: `all(isinstance(...))` tells a reader the values are
    #: integers and tells the type checker nothing, so the sort key was
    #: `Any | None` — *a comparison on a value that might be `None` is a
    #: TypeError waiting for the first export that omits one.*
    def _ordinal(doc: Mapping[str, Any]) -> int | None:
        value = doc.get("ledger_ordinal")
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        return None

    order_findings: list[str] = []
    ordinals = [_ordinal(doc) for doc in docs]
    #: ⚠ **THE UNATTESTED RECORDS MUST BE A LEADING PREFIX** to be a boundary at
    #: all. Interleaved gaps are not a chain reaching back past the stamp; they
    #: are an export this reader cannot order, and it says so rather than
    #: inventing a boundary that would let a record be slipped into the gap.
    boundary = 0
    while boundary < len(ordinals) and ordinals[boundary] is None:
        boundary += 1
    #: ⚠⚠ **THE TAIL IS NARROWED TO `int` BEFORE IT ORDERS ANYTHING**, and the
    #: pairs are built typed — the same discipline the paragraph above states,
    #: for the same reason (`exp032`). My first cut wrote
    #: `pairs.sort(key=lambda pair: pair[0])` over `int | None`, which `mypy`
    #: refused and was right to: *a comparison on a value that might be `None`
    #: is a TypeError waiting for the first export that omits one.* The
    #: `attested_tail` flag tells a READER the values are integers and tells
    #: the type checker nothing, which is exactly the trap that paragraph
    #: documents — reintroduced one function below it.
    tail: list[int] = []
    attested_tail = True
    for o in ordinals[boundary:]:
        if o is None:
            attested_tail = False
            break
        tail.append(o)

    def _sorted_tail() -> list[Mapping[str, Any]]:
        pairs: list[tuple[int, int]] = [(o, i) for i, o in enumerate(tail)]
        pairs.sort(key=lambda pair: pair[0])
        #: ⚠ `ORDER-DISAGREES` names the LISTED ordinal at the first index where
        #: the listing and the attested order part company — the record whose
        #: own ordinal says it does not belong where the export put it.
        for want, (ordinal, index) in enumerate(pairs):
            if index != want:
                order_findings.append(f"{ORDER_DISAGREES}:ordinal={tail[want]}")
                break
        return [docs[boundary + index] for _o, index in pairs]

    #: ⚠ The first hole in the attested run, counted from 0 — a record the
    #: export does not carry (`ORDINAL-GAP`).
    _nums = sorted(o for o in ordinals if o is not None)
    if _nums:
        #: ⚠⚠ **THE RUN MUST START AT 0 ONLY WHEN NOTHING PRECEDES IT.** With an
        #: unstamped prefix the first ordinal is wherever the stamping began, and
        #: demanding 0 reported a GAP for every chain reaching back past the
        #: boundary — calling records that are merely UNSTAMPED missing, which
        #: then denied the whole export completeness for the wrong reason.
        _want = 0 if boundary == 0 else _nums[0]
        for _o in _nums:
            if _o != _want:
                order_findings.append(f"{ORDINAL_GAP}:ordinal={_want}")
                break
            _want += 1
    if docs and attested_tail and boundary == 0:
        docs = _sorted_tail()
        provenance = ORDER_FROM_LEDGER_ORDINAL
    elif docs and attested_tail and boundary < len(docs):
        docs = docs[:boundary] + _sorted_tail()
        provenance = ORDER_FROM_LEDGER_ORDINAL_AFTER_BOUNDARY
    else:
        #: ⚠⚠ **BY POSITION, NEVER BY LISTING ORDER** (*order is by
        #: ordinal, else by signed position, never by listing order*). This kept
        #: the listing, so an export that merely LISTED its records out of order
        #: was read in that order — and a verdict could appear to follow the act
        #: it admitted. The order is still reported UNATTESTED, because a
        #: position is unique per request and attests no global sequence.
        #: ⚠ Narrowed to `int` as it is collected, for the reason above: a
        #: typed list of pairs, never an `isinstance` check the checker cannot
        #: see through.
        placed: list[tuple[int, Mapping[str, Any]]] = []
        for doc in docs:
            at = doc.get("position")
            if not isinstance(at, int) or isinstance(at, bool):
                placed = []
                break
            placed.append((at, doc))
        if placed:
            placed.sort(key=lambda pair: pair[0])
            docs = [doc for _at, doc in placed]
        provenance = ORDER_FROM_EXPORT_SEQUENCE
        order_findings.append(ORDER_UNATTESTED)

    out: list[ExportedRecord] = []
    unverified: list[str] = []
    for index, env in enumerate(docs):
        raw = env.get("payload_canonical_bytes")
        if not isinstance(raw, str):
            raise ExportRefused(
                "EXPORT-RECORD-INCOMPLETE",
                f"envelope {index} carries no payload_canonical_bytes; a record "
                f"whose bytes are absent cannot be read and must not be guessed at")
        try:
            data = bytes.fromhex(raw)
            payload = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExportRefused("EXPORT-RECORD-UNDECODABLE",
                                f"envelope {index}: {type(exc).__name__}") from None
        if not isinstance(payload, Mapping):
            raise ExportRefused("EXPORT-RECORD-UNDECODABLE",
                                f"envelope {index}'s payload is not a map")
        sig = env.get("signature_bytes")
        verified, detail = _verify(
            data, bytes.fromhex(sig) if isinstance(sig, str) else None,
            env.get("envelope_era"), directory)
        if verified is not True:
            unverified.append(str(env.get("envelope_id") or index))
        out.append(ExportedRecord(
            envelope_kind=str(env.get("envelope_kind")),
            payload=payload,
            digest=hashlib.sha256(data).hexdigest(),
            order_index=index,
            request_position=env.get("position")
            if isinstance(env.get("position"), int) else None,
            request_id=str(env["request_id"]) if env.get("request_id") else None,
            signature_verified=verified,
            envelope_era=str(env["envelope_era"]) if env.get("envelope_era")
            else None,
            envelope_id=str(env["envelope_id"]) if env.get("envelope_id") else None,
            detail=detail,
        ))
    #: ⚠⚠ **THE BOUNDARIES COME OFF THE RECORD, HERE, ONCE**. Every
    #: reader of every format goes through this function, so a boundary record
    #: in the envelopes reaches the `/1` public reader, the `/2` internal one and
    #: `assess_chain` by the same line — *a derivation written at each entry
    #: point is a derivation that will be forgotten at the next one*.
    stated, boundary_findings = _boundaries_of_records(out)
    return ExportedChain(records=tuple(out), order_provenance=provenance,
                         order_findings=tuple(order_findings),
                         scoped_to_request=scoped_to_request,
                         unverified=tuple(unverified),
                         approval_identity_boundary=stated.get(
                             "approval_identity_boundary"),
                         ledger_ordinal_boundary=stated.get(
                             "ledger_ordinal_boundary"),
                         boundary_findings=tuple(boundary_findings))


def _boundaries_of_records(
        records: Sequence[ExportedRecord]) -> tuple[dict[str, int], list[str]]:
    """What the chain's own regime-boundary records state, and what was found.

    ⚠ **A FIELD IS NARROWED WHERE IT IS READ, NEVER COERCED** (`exp032`): a
    value that is not a non-negative `int` is DROPPED, so a boundary nobody
    signed as a number cannot become one. A bool is dropped too —
    `isinstance(True, int)` holds and `True` would read as ordinal 1.

    ⚠ **A RECORD NO KEY VERIFIES STATES NOTHING HERE.** It is not ignored: it is
    evidence, and `reevaluate_chain` refuses the verdicts that need it, naming
    the kind. Reading an unverified boundary would be worse
    than reading none — the reader would apply a regime nobody attested.

    ⚠ **TWO RECORDS THAT DISAGREE DECIDE NOTHING.** The field is left absent and
    the disagreement is REPORTED: a boundary does not move, so two signed claims
    about one deployment mean the reader cannot say which regime held, and
    *a reader with two rules and no way to choose between them has no rule.*
    """
    seen: dict[str, set[int]] = {name: set() for name in BOUNDARY_FIELDS}
    for record in records:
        if record.envelope_kind != BOUNDARY_RECORD_KIND:
            continue
        if record.signature_verified is not True:
            continue
        for name in BOUNDARY_FIELDS:
            value = record.payload.get(name)
            if (isinstance(value, int) and not isinstance(value, bool)
                    and value >= 0):
                seen[name].add(value)
    stated: dict[str, int] = {}
    findings: list[str] = []
    for name, values in seen.items():
        if len(values) == 1:
            stated[name] = next(iter(values))
        elif len(values) > 1:
            findings.append(f"BOUNDARY-RECORDS-DISAGREE:{name}")
    return stated, findings


def read_export(source: Mapping[str, Any] | str | pathlib.Path, *,
                directory: KeyDirectory | None = None) -> ExportedChain:
    """Read one `boundry-kernel-export/1` document, or the path to one."""
    if isinstance(source, (str, pathlib.Path)):
        path = pathlib.Path(source)
        if not path.is_file():
            raise ExportRefused("EXPORT-ABSENT", "the export file does not exist")
        doc = json.loads(path.read_text(encoding="utf-8"))
    else:
        doc = source
    if not isinstance(doc, Mapping):
        raise ExportRefused("EXPORT-SHAPE", "an export is a JSON object")
    declared = doc.get("export_format")
    if declared != EXPORT_FORMAT:
        raise ExportRefused(
            "EXPORT-FORMAT-UNDECLARED",
            f"this reader declares {EXPORT_FORMAT!r} and the document names "
            f"{declared!r}; an unrecognised format stops verification rather "
            f"than being read on the assumption that it is close enough")
    envelopes = doc.get("envelopes")
    if not isinstance(envelopes, list) or not all(isinstance(e, Mapping)
                                                  for e in envelopes):
        raise ExportRefused("EXPORT-SHAPE", "envelopes must be a list of objects")
    request = doc.get("request_id")
    return read_envelopes(envelopes, directory=directory,
                          scoped_to_request=str(request) if request else None)


def agrees_with_recomputation(record: ExportedRecord) -> bool:
    """Does this package's own canonical form reproduce the record's digest?

    ⚠ **THE ONE PLACE THE TWO IMPLEMENTATIONS MEET ON BYTES.** The export gives
    canonical bytes; this re-serialises the parsed payload with the verifier's
    own canonical form and compares the digest. A disagreement is a finding
    about the canonical form, not about the record.
    """
    return content_hash(record.payload) == record.digest \
        and hashlib.sha256(canonical_bytes(record.payload)).hexdigest() == record.digest

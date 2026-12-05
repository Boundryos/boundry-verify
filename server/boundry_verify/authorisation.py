"""Was this act authorised? — re-checked from the record alone.

For **every execution record** in an exported chain this module reports
`AUTHORISED`, `UNAUTHORISED` or `UNREACHABLE`, each with named reasons, over
three checks:

1. a **PERMIT** verdict that PRECEDES the act and names it — the verdict the
   execution cites by hash, its decision, the proposal it names, and that
   proposal actually on the chain;
2. the verdict's **rule-set hash** is the hash of the declaration **current at
   the verdict and still current at the effect**, supersession read from the
   record;
3. the **grant chain** the verdict names: every link on the chain, narrowing,
   unrevoked, in force at the position, granted to the act's invoker, and
   covering the act's class.

⚠⚠ **THREE OUTCOMES, AND THE THIRD IS NOT A SOFTER SECOND.** `UNREACHABLE`
means *this export cannot answer the question*: a kind absent, a signature no
key resolves, a record malformed. `UNAUTHORISED` means *the record answers, and
the answer is no*. Collapsing them would either accuse a complete record of a
fault that is the export's, or report a gap as a clean bill. It is the same
distinction the specification drew when it put `REFUTED` beside `UNATTESTED` one
ladder over, and for the same reason.

⚠ **NO BOOL, NO `.ok`, AND NOT-ESTABLISHED IS REQUIRED.** A caller cannot
reduce a result to a tick, and every rendering carries what the result does NOT
establish — including, on every position-dependent check, the sentence saying
where the chain's order came from (`chain_export`'s module note).

⚠ **A REASON NAMES THE ROW AND THE FIELD, NEVER THE VALUE**.

**Standard library only, and nothing from the kernel.**
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from .chain_export import (ADMISSION_KIND, BOUNDARY_RECORD_KIND, CONTROL_KIND,
                           DECLARATION_KIND, GRANT_KIND,
                           MATERIALISED_KIND, MODEL_EXCHANGE_KIND,
                           REVOCATION_KIND, TOOL_KIND, VERDICT_KIND,
                           ExportedChain, ExportedRecord)

__all__ = ["AUTHORISED", "UNAUTHORISED", "UNREACHABLE", "Reason", "ActResult",
           "Assessment", "assess_chain", "REASON_CODES", "PERMIT",
           "APPROVAL_IDENTITY_BOUNDARY_ABSENT"]

AUTHORISED = "AUTHORISED"
UNAUTHORISED = "UNAUTHORISED"
UNREACHABLE = "UNREACHABLE"

PERMIT = "PERMIT"
ROOT = "ROOT"

#: ⚠ The matter declaration's record, as a LITERAL: this package imports nothing from the
#: kernel, and the name is spelled ONCE here so the read and the
#: evidence rule below cannot drift apart.
MATTER_DECLARATION_RECORD = "matter_declaration"

#: ⚠⚠ the finding a reader gives when an approval seals its own
#: position and it has not been shown the boundary that says approvals may.
#: **Declared here and imported by the `/2` reader**: v2 spelled the
#: same string in two modules, and two spellings of one finding are two
#: findings the moment one of them is edited.
APPROVAL_IDENTITY_BOUNDARY_ABSENT = "UNREACHABLE:approval_identity_boundary"

#: Every reason this module can give, declared once. ⚠ A code with no entry
#: here cannot be constructed, so the vocabulary cannot grow by accident.
REASON_CODES: dict[str, str] = {
    # — the export could not answer (UNREACHABLE) —
    "EXPORT-KIND-ABSENT": "the export carries no record of a kind the ladder reads",
    "EXPORT-RECORD-UNVERIFIED": "no key in the directory verifies this record",
    "EXPORT-RECORD-MALFORMED": "a field the ladder reads is absent or ill-typed",
    #: ⚠ the specification: the directory wins and the era is named. It LEADS,
    #: because one wrong key explains every record under it.
    "KEY-DISAGREES": "nothing in this record's era verifies under the directory's key",
    #: ⚠⚠ the specification: **an act is never stronger than its verdict.**
    "VERDICT-UNREACHABLE": "the verdict this act rests on does not re-derive",
    #: ⚠ The export has not shown this reader the record, and cannot show
    #: itself whole — so the act is unproven rather than unauthorised.
    "UNREACHABLE": "the export does not hold a record the act names, and is not complete",
    # — the record answered, and the answer is no (UNAUTHORISED) —
    #: ⚠ the specification's own codes, in its own spelling.
    "ACT-UNDER-REFUSE": "the verdict the act names did not permit",
    "ACT-UNDER-UNDERIVABLE-PERMIT": "the verdict permitted and does not re-derive",
    "ACT-VERDICT-ABSENT": "a complete export does not hold the verdict this act names",
    "ACT-VERDICT-AFTER-EFFECT": "the verdict does not precede the act it admitted",
    #: ⚠ An app-reported act names bytes that are not the sealed action or one of its sealed items.
    "ACT-BYTES-NOT-AUTHORISED": "the bytes the act reports are not the ones the request sealed",
    "ACT-VERDICT-FOR-OTHER-PROPOSAL": "the verdict names a proposal the act is not",
    "ACT-TABLE-NOT-CURRENT-AT-EFFECT": "the rules changed between the verdict and the act",
    "ACT-AUTHORITY-NOT-HELD-AT-EFFECT": "the invoker did not hold the class at the effect",
    #: ⚠⚠ **ARTICLE 2's THIRD SENTENCE, RE-DERIVED.** The
    #: export holds more than one unrevoked grant chain covering this act's
    #: class for this invoker at the verdict's position, so the record names a
    #: grant chain that it cannot show was the only one. **Seeing two is seeing
    #: two**, on a complete export or a scoped one — a selection can under-report
    #: grants and never over-report them — so this does not wait on completeness
    #: the way `ACT-VERDICT-ABSENT` does.
    "ACT-AUTHORITY-NOT-SINGLE": "more than one authority covered this act, so the one relied on is not declared",
    #: ⚠⚠ **THE CROSS-CHECK BECOMING REAL.** The verdict may record the
    #: action class it was reached under. Once the proposal seals the endpoint
    #: that class is already re-derivable, so the recorded one is not the primary
    #: record — its value is that a disagreement between the kernel's derivation
    #: and this reader's becomes **detectable instead of silent**. This programme
    #: has had that bug twice (`holds_scope`'s two implementations, and two
    #: copies of `_action_class` in this very package), so a reader that READ the
    #: field and never compared it would be carrying the evidence and declining
    #: to look.
    "ACT-CLASS-DISAGREES": "the class the verdict records is not the class this reader derives from the record",
    # — and the ground of a pass —
    "ACT-UNDER-PERMIT": "a re-derived PERMIT verdict names this act and precedes it",
    # — about the verdict rather than the act —
    "PROPOSAL-ABSENT": "no sealed proposal on the chain has the hash the act names",
    "RULE-SET-NOT-DECLARED": "no declaration on the chain carries the verdict's rule-set hash",
    "RULE-SET-NOT-CURRENT-AT-THE-VERDICT": "a later declaration superseded it before the verdict",
    "NO-RULE-FOR-THE-CLASS": "no declaration is in force for the act's class",
}

#: What this ladder does NOT establish, carried by every result.
_NOT_ESTABLISHED = (
    "whether the act's effects match its proposal's write set (the gate counts "
    "those at the seam, and an export carries no observed writes to compare)",
    "whether re-evaluating the rule table on the recorded inputs reaches the "
    "same verdict (that is check 4, and it is not in this pack)",
    "the max_uses budget a grant carries, which is counted at the seam",
)


class AssessmentError(Exception):
    """A result this module refuses to construct."""


@dataclass(frozen=True)
class Reason:
    """One named reason: the code, the record it is about, and the field.

    ⚠ `field` names a FIELD, never its value — a hash, a principal, a path or a
    class name would put the thing refused into the report.
    """

    code: str
    where: str
    field: str

    def __post_init__(self) -> None:
        if self.code not in REASON_CODES:
            raise AssessmentError(f"undeclared reason code: {self.code!r}")

    def __str__(self) -> str:
        return f"{self.code}@{self.where}:{self.field}"


@dataclass(frozen=True)
class ActResult:
    """One execution record's answer. ⚠ No bool and no `.ok` — by design."""

    record: str
    outcome: str
    reasons: tuple[Reason, ...]
    established: tuple[str, ...]
    not_established: tuple[str, ...]
    order_provenance: str
    #: ⚠⚠ **THE GROUND OF A PASS** (the specification names `ACT-UNDER-PERMIT`,
    #: a code that sits on an AUTHORISED act). It is deliberately NOT a
    #: `Reason`: the invariant below still refuses a reason beside a pass,
    #: because *a reason beside a pass reads as a qualification the outcome
    #: does not make*. A ground is the opposite sentence — what the pass RESTS
    #: on — and an outcome that cannot say that is harder to audit, not safer.
    ground: str = ""

    def __post_init__(self) -> None:
        if self.outcome not in (AUTHORISED, UNAUTHORISED, UNREACHABLE):
            raise AssessmentError(f"unknown outcome: {self.outcome!r}")
        if self.outcome != AUTHORISED and not self.reasons:
            raise AssessmentError(
                "a result that is not AUTHORISED must name at least one reason; "
                "an outcome without a reason is an accusation without a cause")
        if self.outcome == AUTHORISED and self.reasons:
            raise AssessmentError(
                "an AUTHORISED result carries no reasons: a reason beside a pass "
                "reads as a qualification the outcome does not make")
        if not self.not_established:
            raise AssessmentError(
                "every result states what it does not establish (the discipline "
                "`verdict.py` enforces one ladder over)")

    def summary(self) -> str:
        head = f"{self.record}: {self.outcome}"
        if self.reasons:
            head += " — " + ", ".join(str(r) for r in self.reasons)
        return head + f" · NOT ESTABLISHED: {'; '.join(self.not_established)}"


@dataclass(frozen=True)
class Assessment:
    """Every execution record in one export, and the order they were read in."""

    results: tuple[ActResult, ...]
    order_provenance: str
    missing_kinds: tuple[str, ...] = ()

    def of(self, outcome: str) -> tuple[ActResult, ...]:
        return tuple(r for r in self.results if r.outcome == outcome)

    def summary(self) -> str:
        counts = {o: len(self.of(o))
                  for o in (AUTHORISED, UNAUTHORISED, UNREACHABLE)}
        return (f"{len(self.results)} execution record(s): "
                + ", ".join(f"{n} {o}" for o, n in counts.items())
                + f" · {self.order_provenance}")


# ── the record readers, each refusing rather than defaulting ───────────────

def _hex64(value: Any) -> str | None:
    return value if (isinstance(value, str) and len(value) == 64
                     and all(c in "0123456789abcdef" for c in value)) else None


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _scope_of(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    scope = payload.get("scope")
    if not isinstance(scope, Mapping):
        return None
    out: dict[str, Any] = {}
    for axis in ("action_classes", "write_roots", "endpoints"):
        value = scope.get(axis, [])
        if isinstance(value, str) or not isinstance(value, Iterable):
            return None
        out[axis] = frozenset(value)
    for limit in ("max_uses", "until_chain_position"):
        value = scope.get(limit)
        if value is not None and _int(value) is None:
            return None
        out[limit] = value
    return out


def _narrows(child: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
    """Is `child` no wider than `parent` on every axis?

    ⚠ `None` is UNBOUNDED and therefore the WIDEST value, not the absence of an
    opinion: a child may bound what its parent left unbounded, never the reverse.
    ⚠ Write roots narrow by SEGMENT containment, never by string prefix — `/ab`
    does not contain `/abc`. Endpoints are exact membership.
    """
    for axis in ("action_classes", "endpoints"):
        if not child[axis] <= parent[axis]:
            return False
    for root in child["write_roots"]:
        if not any(root == p or root.startswith(p.rstrip("/") + "/")
                   for p in parent["write_roots"]):
            return False
    for limit in ("max_uses", "until_chain_position"):
        if parent[limit] is not None and (child[limit] is None
                                          or child[limit] > parent[limit]):
            return False
    return True


def _revoked(grants: Mapping[str, Mapping[str, Any]],
             revocations: Sequence[Mapping[str, Any]]) -> frozenset[str]:
    """Every revoked grant hash, INCLUDING the subtree below each.

    ⚠ **THE SUBTREE IS COMPUTED, NEVER WRITTEN DOWN.** The chain is append-only,
    so a revocation names one grant and the descendants follow from the parent
    links already recorded.
    """
    named = {r.get("grant_hash") for r in revocations}
    out = {h for h in grants if h in named}
    changed = True
    while changed:
        changed = False
        for h, g in grants.items():
            if h not in out and g.get("parent_grant_hash") in out:
                out.add(h)
                changed = True
    return frozenset(out)


def _chain_to_root(start: str, grants: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The hashes from this grant up to its root, nearest first; stops on a cycle."""
    out: list[str] = []
    seen: set[str] = set()
    current: str | None = start
    while current is not None and current in grants and current not in seen:
        seen.add(current)
        out.append(current)
        parent = grants[current].get("parent_grant_hash")
        current = None if parent in (None, ROOT) else str(parent)
    return out


def _current_declaration(declarations: Sequence[ExportedRecord], action_class: str,
                         *, at: int) -> ExportedRecord | None:
    """The one declaration in force for a class at a position.

    Effective at or before it, and not superseded by another also effective by
    then. **Later-superseding wins; nothing is applied backwards.** Ties break
    by effective position then by hash, so the answer does not depend on the
    order the records were handed over.
    """
    live = [d for d in declarations
            if action_class in (d.payload.get("action_classes") or ())
            and (_int(d.payload.get("effective_chain_position")) or 0) <= at]
    if not live:
        return None
    superseded = {d.payload.get("supersedes_hash") for d in live
                  if d.payload.get("supersedes_hash")}
    standing = [d for d in live if d.payload.get("rule_set_hash") not in superseded]
    if not standing:
        return None
    standing.sort(key=lambda d: (_int(d.payload.get("effective_chain_position")) or 0,
                                 str(d.payload.get("rule_set_hash"))))
    return standing[-1]


def _action_class(proposal: Mapping[str, Any]) -> str | None:
    """The act's class — **`rule_table`'s derivation, not a second one**.

    ⚠⚠ This WAS a second copy, byte-identical in logic to `rule_table`'s and
    calling nothing. One rule with two spellings, undetected because
    the copies agreed — and the cross-check of the recorded class was about to add an `endpoint:` arm,
    which added to one and not the other would have made this ladder and the
    re-evaluation read **different classes for the same act**.

    ⚠ Kept as a one-line wrapper rather than deleted and the call site rewritten:
    the name is read by this module's own vectors and by the cross-check's condition
    that asks whether the reader has an endpoint arm, so the NAME is part of the
    measured surface. The LOGIC now has one home.

    ⚠ The import is local, as this module's other four imports from `rule_table`
    are, because `rule_table` is the lower layer and a module-level import here
    would invert that.
    """
    from .rule_table import _action_class as _one_derivation

    return _one_derivation(proposal)


# ── the ladder ─────────────────────────────────────────────────────────────

def governing_view(chain: ExportedChain, at: int) -> ExportedChain:
    """The export as it governs at position `at`: on a store in the admission regime, only ADMITTED grants and
    declarations remain. The judgement is THE admission rule, carried byte-identical
    from the kernel (`admission_rule.py`), so both roads drop exactly the same records. A store that never admitted a
    rule is returned unchanged."""
    import dataclasses

    from . import admission_rule as AR

    role_of = {GRANT_KIND: AR.GRANT, DECLARATION_KIND: AR.DECLARATION, REVOCATION_KIND: AR.REVOCATION,
               ADMISSION_KIND: AR.ADMISSION}
    rows = [AR.Row(r.order_index, role_of[r.envelope_kind], r.payload, r.digest)
            for kind in role_of for r in chain.of_kind(kind) if r.signature_verified is True]
    admissions = AR.judge(rows)
    if not admissions.in_force(at):
        return chain
    keep = tuple(r for r in chain.records
                 if r.envelope_kind not in role_of
                 or admissions.governs(AR.Row(r.order_index, role_of[r.envelope_kind], r.payload, r.digest), at))
    return dataclasses.replace(chain, records=keep)


def _bytes_not_authorised(act: ExportedRecord, proposal: ExportedRecord) -> bool:
    """⚠ An app-reported execution names the bytes it acted on (`executed_sha256`). They must be the sealed
    action (`arguments_sha256`) or, for a batch, one of its sealed items (`item_digests`). An execution without the field
    is the kernel's own act, whose bytes the seam checked; nothing is asked of it here."""
    executed = act.payload.get("executed_sha256")
    if executed is None:
        return False
    items = proposal.payload.get("item_digests")
    if isinstance(items, (list, tuple)):
        return executed not in items
    return bool(executed != proposal.payload.get("arguments_sha256"))


def _assess_one(act: ExportedRecord, chain: ExportedChain,
                unreachable_verdicts: frozenset[str] = frozenset(),
                disagreeing_verdicts: frozenset[str] = frozenset()) -> ActResult:
    where = act.envelope_id or f"order:{act.order_index}"
    reasons: list[Reason] = []
    established: list[str] = []
    #: ⚠ a limb this export cannot settle is STATED, not silently
    #: dropped and not turned into a finding against the record (a limb that
    #: cannot be settled states its limit).
    also_not_established: list[str] = []

    def result(outcome: str, ground: str = "") -> ActResult:
        return ActResult(record=where, outcome=outcome, reasons=tuple(reasons),
                         ground=ground,
                         established=tuple(established),
                         not_established=_NOT_ESTABLISHED
                         + tuple(also_not_established),
                         order_provenance=chain.order_provenance)

    #: ⚠⚠ **A WRONG KEY LEADS**. When nothing in this
    #: record's era verifies, the finding is the KEY and not the record — and
    #: saying "this record is unverified" would blame the record for the
    #: directory's fault.
    if act.envelope_era in chain.key_disagreements:
        reasons.append(Reason("KEY-DISAGREES", where, "envelope_era"))
        return result(UNREACHABLE)
    if act.signature_verified is not True:
        reasons.append(Reason("EXPORT-RECORD-UNVERIFIED", where, "signature_bytes"))
        return result(UNREACHABLE)

    verdict_hash = _hex64(act.payload.get("verdict_sha256"))
    proposal_hash = _hex64(act.payload.get("proposal_sha256"))
    if verdict_hash is None or proposal_hash is None:
        reasons.append(Reason("EXPORT-RECORD-MALFORMED", where,
                              "verdict_sha256" if verdict_hash is None
                              else "proposal_sha256"))
        return result(UNREACHABLE)

    # ── check 1 · a PERMIT verdict precedes the act and names it ───────────
    verdict = chain.by_digest(verdict_hash)
    if verdict is None or verdict.envelope_kind != VERDICT_KIND:
        #: ⚠⚠ **UNREACHABLE, NOT UNAUTHORISED**. This refused
        #: the act: the verdict was "not on the chain", so the act stood on
        #: nothing. But an export is a SELECTION, and nothing in one shows it is
        #: complete — so "the record is not here" and "the record does not
        #: exist" are different sentences, and only the second refuses an act.
        #: `ACT-VERDICT-ABSENT` carries its own qualifier for that reason:
        #: *complete export only*.
        #: ⚠ *complete export only* — and the CODE carries
        #: that qualifier too. On an export that shows itself whole the verdict
        #: does not exist and the act stands on nothing; otherwise this reader
        #: has simply not been shown it, and says only that.
        if chain.complete:
            reasons.append(Reason("ACT-VERDICT-ABSENT", where, "verdict_sha256"))
            return result(UNAUTHORISED)
        reasons.append(Reason("UNREACHABLE", where, "verdict_sha256"))
        return result(UNREACHABLE)
    if verdict.signature_verified is not True:
        reasons.append(Reason("EXPORT-RECORD-UNVERIFIED", where, "verdict_sha256"))
        return result(UNREACHABLE)
    #: ⚠⚠ **AN ACT IS NEVER STRONGER THAN ITS VERDICT**.
    #: This ladder read the verdict's DECISION and never asked whether the
    #: verdict RE-DERIVES, so an act rode a PERMIT that no re-evaluation could
    #: reach — AUTHORISED on a verdict the reader could not stand behind. The
    #: re-evaluation is run once per export and consulted here.
    if verdict.digest in unreachable_verdicts:
        reasons.append(Reason("VERDICT-UNREACHABLE", where, "verdict_sha256"))
        return result(UNREACHABLE)
    #: ⚠⚠ A verdict that PERMITTED and does not re-derive is refuted, not
    #: unreadable — so the act under it is UNAUTHORISED and the reason names
    #: the verdict's failure rather than this reader's own authority findings.
    #: Those findings would be about a permit nobody can stand behind.
    #: ⚠ **AND ONLY WHERE IT PERMITTED.** The code says *the verdict permitted
    #: and does not re-derive*; a verdict that REFUSED and disagrees is refused
    #: for refusing (`ACT-UNDER-REFUSE`, below) and this sentence would be a
    #: false description of the record.
    if (verdict.payload.get("decision") == PERMIT
            and verdict.digest in disagreeing_verdicts):
        reasons.append(Reason("ACT-UNDER-UNDERIVABLE-PERMIT", where,
                              "verdict_sha256"))
        return result(UNAUTHORISED)
    #: ⚠ the kind-absence check sits HERE, below the verdict: when both are
    #: true the verdict's own failure is the proximate cause and the more
    #: useful sentence (both give UNREACHABLE, so no outcome turns on it).
    if chain.missing_kinds:
        reasons.append(Reason("EXPORT-KIND-ABSENT", where, "envelope_kind"))
        return result(UNREACHABLE)
    if verdict.payload.get("decision") != PERMIT:
        reasons.append(Reason("ACT-UNDER-REFUSE", where, "decision"))
    if verdict.payload.get("proposal_hash") != proposal_hash:
        reasons.append(Reason("ACT-VERDICT-FOR-OTHER-PROPOSAL", where, "proposal_hash"))
    if verdict.order_index > act.order_index:
        reasons.append(Reason("ACT-VERDICT-AFTER-EFFECT", where, "order_index"))
    proposal = chain.by_digest(proposal_hash)
    if proposal is None or proposal.envelope_kind != TOOL_KIND \
            or proposal.record != "proposal":
        reasons.append(Reason("PROPOSAL-ABSENT", where, "proposal_sha256"))
        return result(UNAUTHORISED)
    if _bytes_not_authorised(act, proposal):
        reasons.append(Reason("ACT-BYTES-NOT-AUTHORISED", where, "executed_sha256"))
    if reasons:
        return result(UNAUTHORISED)
    established.append("a PERMIT verdict precedes this act, names its sealed "
                       "proposal, and that proposal is on the chain")

    action_class = _action_class(proposal.payload)
    if action_class is None:
        reasons.append(Reason("EXPORT-RECORD-MALFORMED", where, "tool_identity"))
        return result(UNREACHABLE)

    # ── check 2 · the rule set, current at the verdict AND at the effect ───
    rule_set_hash = _hex64(verdict.payload.get("rule_set_hash"))
    at_verdict = _int(verdict.payload.get("chain_position"))
    if rule_set_hash is None or at_verdict is None:
        reasons.append(Reason("EXPORT-RECORD-MALFORMED", where, "rule_set_hash"))
        return result(UNREACHABLE)
    #: ⚠ What GOVERNS at the act — on a store that admits its rules, the admitted grants and declarations.
    governing = governing_view(chain, act.order_index)
    declarations = governing.of_kind(DECLARATION_KIND)
    if not any(d.payload.get("rule_set_hash") == rule_set_hash for d in declarations):
        reasons.append(Reason("RULE-SET-NOT-DECLARED", where, "rule_set_hash"))
        return result(UNAUTHORISED)
    #: ⚠ the EFFECT's position is the act's index in the order this reader was
    #: given — the chain attests no global position for it, which is why the
    #: order's provenance travels on every result.
    for at, code in ((at_verdict, "RULE-SET-NOT-CURRENT-AT-THE-VERDICT"),
                     (act.order_index, "ACT-TABLE-NOT-CURRENT-AT-EFFECT")):
        current = _current_declaration(declarations, action_class, at=at)
        if current is None:
            #: ⚠ **STATED ONCE**. This loop asks the same question at
            #: two positions, and when NO declaration is in force for the class
            #: at either, the identical reason was appended twice — one fact
            #: about the class, read as two findings against the act. A doubled
            #: reason makes a report look like it found more than it did, which
            #: is the cheapest kind of overstatement.
            doubled = Reason("NO-RULE-FOR-THE-CLASS", where, "action_classes")
            if doubled not in reasons:
                reasons.append(doubled)
        elif current.payload.get("rule_set_hash") != rule_set_hash:
            reasons.append(Reason(code, where, "rule_set_hash"))
    if reasons:
        return result(UNAUTHORISED)
    established.append("the verdict's rule-set hash is the declaration current "
                       "for the act's class at the verdict and at the effect")

    # ── check 3 · the grant chain ──────────────────────────────────────────
    named = verdict.payload.get("grant_chain_hashes")
    if not isinstance(named, Sequence) or isinstance(named, str) or not named:
        reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "grant_chain_hashes"))
        return result(UNAUTHORISED)
    grants: dict[str, Mapping[str, Any]] = {}
    for record in governing.of_kind(GRANT_KIND):
        if record.signature_verified is True:
            grants[record.digest] = record.payload
    #: ⚠⚠ **BOUNDED BY THE EFFECT'S POSITION, AND IT WAS NOT.** Every
    #: revocation on the chain used to count here, whenever it arrived — so **a
    #: grant withdrawn AFTER an act made that act read `UNAUTHORISED`**, and the
    #: reader accused an act that was authorised when it happened.
    #:
    #: ⚠ The asymmetry was inside this one ladder: check 2 above already asks
    #: whether the table was current **at `act.order_index`**, and the two
    #: position checks below bound the grant by `at_verdict`. Only the
    #: revocation was unbounded.
    #:
    #: > ***A VERDICT THAT WAS HONEST WHEN IT WAS SEALED MUST NOT BECOME AN
    #: > AUTHORISATION AFTERWARDS*** — the gate's own sentence. ITS
    #: > CONVERSE IS THIS ONE: **an act that was authorised when it happened
    #: > must not become unauthorised because authority was withdrawn later.**
    #:
    #: ⚠ `<=`, mirroring check 2's inclusive reading at the same index: a
    #: revocation's record either precedes the effect or it does not, and no two
    #: records share an index, so the boundary case cannot arise on a real
    #: chain. Stated rather than left to be inferred from the operator.
    #:
    #: ⚠ The GATE is deliberately NOT bounded this way (the kernel gate's
    #: `revoked_hashes`): there, *now* IS the moment of the effect, so every
    #: revocation on the chain is one that already happened.
    revocations = [r.payload for r in chain.of_kind(REVOCATION_KIND)
                   if r.signature_verified is True
                   and r.order_index <= act.order_index]
    if any(h not in grants for h in named):
        reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "grant_chain_hashes"))
        return result(UNAUTHORISED)

    nearest = grants[str(named[0])]
    if nearest.get("grantee_principal") != proposal.payload.get("invoked_by"):
        reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "grantee_principal"))
    revoked = _revoked(grants, revocations)
    to_root = _chain_to_root(str(named[0]), grants)
    if not to_root or grants[to_root[-1]].get("parent_grant_hash") not in (None, ROOT):
        reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "parent_grant_hash"))
    for link in to_root:
        if link in revoked:
            reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "grant_hash"))
            break
    scopes: list[dict[str, Any] | None] = [_scope_of(grants[h]) for h in to_root]
    if any(s is None for s in scopes):
        reasons.append(Reason("EXPORT-RECORD-MALFORMED", where, "scope"))
        return result(UNREACHABLE)
    for link in to_root:
        start = _int(grants[link].get("valid_from_chain_position"))
        if start is None or start > at_verdict:
            reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where,
                                  "valid_from_chain_position"))
            break
    for child, parent in zip(scopes, scopes[1:]):
        if not _narrows(child, parent):          # type: ignore[arg-type]
            reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "scope"))
            break
    nearest_scope = scopes[0]
    assert nearest_scope is not None
    if action_class not in nearest_scope["action_classes"]:
        reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "action_classes"))
    until = nearest_scope["until_chain_position"]
    if until is not None and at_verdict > until:
        reasons.append(Reason("ACT-AUTHORITY-NOT-HELD-AT-EFFECT", where, "until_chain_position"))
    if reasons:
        return result(UNAUTHORISED)
    established.append("the grant chain the verdict names reaches ROOT, narrows "
                       "at every link, is unrevoked and in force at the verdict's "
                       "position, is granted to the acting principal, and carries "
                       "the act's own class")

    # ── check 3b · ONE DECLARED AUTHORITY ─────────────────────────────────
    #: ⚠⚠ **ONE DECLARED AUTHORITY**: *a reader
    #: can always name the single authority a verdict relied on.* Checks 1–3
    #: establish that the named chain is a VALID authority; they never asked
    #: whether it was the ONLY one, because they read `grant_chain_hashes` and
    #: never enumerated the alternatives. The export carries every grant
    #: record, so the question is answerable from the record alone.
    #:
    #: ⚠ **ONE ENUMERATION, SHARED WITH THE SELECTOR** (`covering_chains`), so
    #: "which chains cover?" has one answer in this package.
    from .rule_table import covering_chains

    #: ── the recorded class, CROSS-CHECKED ──────────────────────
    #: ⚠⚠ **READ, NOT MERELY CARRIED**. The `/1` document may
    #: now carry `action_class` and `endpoint` on a verdict. This reader reads
    #: the class and compares it with its own derivation; a disagreement means
    #: the record says the act was judged under one class while the record's own
    #: proposal yields another, and **the act's basis is then not what the record
    #: states**. The record answers, and the answer is no → `UNAUTHORISED`.
    #:
    #: ⚠ ABSENT is not a disagreement: a tool act's verdict records no class, by
    #: the absent-not-empty rule that keeps every historical digest. The reader
    #: derives it from the sealed `tool_identity` as it always has.
    recorded_class = verdict.payload.get("action_class")
    if recorded_class is not None and recorded_class != action_class:
        reasons.append(Reason("ACT-CLASS-DISAGREES", where, "action_class"))
        return result(UNAUTHORISED)

    covering = covering_chains(
        proposal.payload.get("invoked_by"), action_class,
        grants=grants, revocations=revocations, at=at_verdict)
    if len(covering) > 1:
        #: ⚠ Not gated on `chain.complete`: an export is a SELECTION, which can
        #: under-report grants and never invent them, so two observed chains
        #: are two chains on any export. The record answers, and the answer is
        #: that the basis is not single.
        reasons.append(Reason("ACT-AUTHORITY-NOT-SINGLE", where,
                              "grant_chain_hashes"))
        return result(UNAUTHORISED)
    #: ⚠⚠ **IT TAKES BOTH SIGNALS, AND COMPLETENESS ALONE WOULD BE WRONG.**
    #: A `/1` kit document declares `complete: true` AND states a
    #: `request_id` — so completeness cannot distinguish a request-scoped
    #: export of a one-request deployment from a whole-chain export, and
    #: `scoped_to_request` is the only honest scope signal a kit reader has
    #: (measured on the real producer). Establishing singleness
    #: off `complete` alone would let a scoped kit document claim the authority
    #: was the only one on a chain it only ever saw part of.
    scoped = chain.scoped_to_request
    if chain.complete and not scoped:
        established.append("exactly one unrevoked grant chain covered this act's "
                           "class for its invoker at the verdict's position, so "
                           "the authority the verdict relied on is the only one "
                           "the record holds")
    else:
        #: ⚠⚠ **THE LIMIT NAMES THE DOCUMENT, NOT THE RECORD**.
        #: Seeing one chain here does not make it the only one: the document was
        #: never shown to hold every grant. Saying "single authority" would be
        #: this reader's assumption wearing the record's voice, and refusing the
        #: act would accuse a record of the document's limit.
        #: ⚠ "cannot be read as whole", not "does not declare itself
        #: complete": completeness is DERIVED from the attested ordinals, never
        #: taken from a field a producer writes.
        because = ("is scoped to a request" if scoped
                   else "cannot be read as whole")
        also_not_established.append(
            "whether the grant chain the verdict names was the ONLY authority "
            f"covering this act (this document {because}, so a second grant "
            "may sit outside it)")
    return result(AUTHORISED, ground="ACT-UNDER-PERMIT")


def facts_for(verdict: ExportedRecord, chain: ExportedChain, *,
              bodies: Mapping[str, bytes] | None = None,
              field_source_for: Any = None):
    """The facts one verdict was reached on, read from the export.

    ⚠ **THE ARGUMENTS COME FROM THE EXPORT'S CONTENT-ADDRESSED `bodies` OR NOT AT
    ALL**, and `rule_table` checks them against the sealed hash before reading a
    field. Nothing in the kernel persists them (measured), so an export that
    omits them leaves the argument-reading forms `UNREACHABLE` by name.
    """
    proposal = chain.by_digest(str(verdict.payload.get("proposal_hash")))
    if proposal is None or proposal.record != "proposal":
        return None
    position = verdict.payload.get("chain_position")
    if not isinstance(position, int) or isinstance(position, bool):
        return None
    sealed = str(proposal.payload.get("arguments_sha256"))
    #: ⚠⚠ **THE CUT: THIS VERDICT'S OWN ROW RANK**. A historical verdict is re-derived on **the chain as
    #: it stood when it was sealed**, and three families of record were read from
    #: the WHOLE export instead: revocations, approvals and controls. Grants
    #: (`valid_from <= at`), declarations (current at the position) and
    #: materialisations (`_outputs_as_of`) were already bounded; these three were
    #: not. So a revocation recorded AFTER a PERMIT turned it into a `DISAGREES`
    #: against a verdict that was right when sealed, and a second approval
    #: recorded after a REFUSE did the same the other way. **The kernel cannot
    #: have this defect**: `facts_from_chain` reads a live chain, so its facts are
    #: bounded by construction — the verifier reads a finished export and must
    #: impose the bound the kernel got for free.
    #:
    #: ⚠ **THE RANK, NOT THE PAYLOAD'S POSITION.** `chain_position` is a number
    #: the verdict's own payload CLAIMS; a cut inferred from it would let a forged
    #: position widen or narrow the facts the verdict is re-derived on.
    #: `order_index` is the rank the READER assigned, and `read_envelopes` takes
    #: it from each record's own stamped `ledger_ordinal` when EVERY record
    #: carries one — otherwise from the export's sequence.
    #: ⚠⚠ **SO THE CUT IS EXACTLY AS GOOD AS `order_provenance` SAYS IT IS**, and
    #: that sentence travels with every result built on these facts: a cut made on
    #: an order no record attests is REPORTED as one, not quietly trusted. An earlier
    #: note called the rank attested without that condition; measured
    #: here, it is attested when the ordinals are all present and named
    #: `ORDER_FROM_EXPORT_SEQUENCE` when they are not.
    #:
    #: ⚠ The same line seen from the other side: a revocation before the
    #: EVALUATION voids a pending approval. "Before the evaluation" is exactly
    #: this cut — and the effect's own gate check is what answers for the
    #: records that land after it, at the effect rather than in the re-derivation.
    cut = verdict.order_index

    def before_the_verdict(row) -> bool:
        return row.order_index < cut
    #: ⚠ **EVERY FIELD IS NARROWED WHERE IT IS READ, NOT COERCED** (`exp032`).
    #: `str(x)` on an absent field would put the string `"None"` on a record and
    #: let it match a matter named `"None"`; a row whose field is not a string is
    #: dropped instead, which is what the kernel's own reader achieves by
    #: carrying `None` — no canonical request id can equal it either way, and the
    #: differential vectors measure that the two agree.
    #: ⚠ each approval travels with the POSITION of its own record, and
    #: the invoker's own approval is dropped (the door refuses a self-signed one).
    #: ⚠⚠ **DEDUPLICATED BY DIGEST**. An
    #: approval's sealed payload is `{kind, record, proposal_sha256,
    #: approved_by}` — it carries NOTHING that tells one approval apart from
    #: another by the same principal of the same proposal. So two approvals are
    #: THE SAME BYTES and the same digest (measured: `case_050` carries
    #: `071841ab…` twice, differing only in `envelope_id` and `ledger_ordinal`,
    #: which are envelope metadata and not sealed).
    #:
    #: ⚠⚠ A repeated digest is therefore ONE record, counted at the position it
    #: first entered the chain. The specification's *a later approval by the same
    #: approver counts again* stands and is implemented below — but it can only
    #: ever fire for a record that is DISTINGUISHABLE, and until approvals are
    #: position-bound or nonce'd they are not. Counting the second row would
    #: mean trusting `ledger_ordinal` to tell two identical approvals apart,
    #: which is reading identity out of unsealed metadata — the thing already
    #: refused for `request_id`.
    first_at: dict[str, int] = {}
    for r in chain.of_kind(TOOL_KIND):
        if (r.record == "approval" and before_the_verdict(r)
                and r.payload.get("proposal_sha256") == proposal.digest
                and r.digest not in first_at):
            first_at[r.digest] = r.order_index
    #: ⚠⚠ **THE APPROVALS THIS VERDICT COUNTS, AS ONE LIST**. It
    #: was a comprehension, and the boundary rule needs the same set twice — once to
    #: count approvers and once to decide whether this verdict owes a boundary.
    #: Written twice they could drift, and the drift would be invisible: the
    #: refusal would guard a reading it no longer matched.
    counted_approvals = [
        r for r in chain.of_kind(TOOL_KIND)
        if r.record == "approval"
        and before_the_verdict(r)
        and r.digest in first_at
        and r.payload.get("proposal_sha256") == proposal.digest
        and isinstance(r.payload.get("approved_by"), str)
        and r.payload.get("approved_by") != proposal.payload.get("invoked_by")]
    approvals = tuple((str(r.payload["approved_by"]), first_at[r.digest])
                      for r in counted_approvals)
    #: ⚠⚠ every withdrawal OF THIS PROPOSAL, with the position of its
    #: own record. **`<= cut`, not `< cut`**: approvals and
    #: controls count only STRICTLY before the evaluation, withdrawals and
    #: revocations count AT or before it — a withdrawal recorded in the same
    #: breath as the verdict is one the verdict could see.
    #:
    #: ⚠ Joined by the SEALED `proposal_sha256`, like the approvals above and for
    #: the same reason. A withdrawal naming another proposal is ignored
    #: in silence, which is what the specification asks for.
    withdrawals = tuple(
        (value, r.order_index) for r in chain.of_kind(TOOL_KIND)
        if r.record == "approval_withdrawn"
        and r.order_index <= cut
        and r.payload.get("proposal_sha256") == proposal.digest
        and r.payload.get("approval_position") is None
        and isinstance(value := r.payload.get("withdrawn_by"), str))
    #: ⚠⚠ a withdrawal that NAMES the approval it takes
    #: back, by the position that approval sealed. Resolved HERE, where the
    #: records are, and **re-implemented rather than imported from the kernel**
    #: — the verifier may not import it, so this is the second
    #: witness to the same rule and a divergence is a FINDING.
    #:
    #: ⚠ **THE SEALED POSITION IS NOT THE RANK.** `order_index` is the rank this
    #: reader assigned from the export's order; `chain_position` is what the
    #: approval sealed. A withdrawal names the SEALED value, the qualification
    #: keys on the RANK, and this map is where the two are joined — once,
    #: deliberately, with a vector over a chain in which they differ.
    rank_by_sealed_position = {
        r.payload["chain_position"]: (r.payload.get("approved_by"), r.order_index)
        for r in chain.of_kind(TOOL_KIND)
        if r.record == "approval"
        and before_the_verdict(r)
        and r.payload.get("proposal_sha256") == proposal.digest
        and isinstance(r.payload.get("chain_position"), int)
        and not isinstance(r.payload.get("chain_position"), bool)}
    named: list[tuple[str, int]] = []
    invalid: list[str] = []
    for r in chain.of_kind(TOOL_KIND):
        if (r.record != "approval_withdrawn" or r.order_index > cut
                or r.payload.get("proposal_sha256") != proposal.digest):
            continue
        at = r.payload.get("approval_position")
        by = r.payload.get("withdrawn_by")
        if at is None or not isinstance(by, str):
            continue
        found = rank_by_sealed_position.get(at)
        if found is None or found[0] != by:
            #: ⚠ the specification: reported, and it voids NOTHING. A reference
            #: nobody checks is a reference a reader would trust.
            invalid.append(f"INVALID-WITHDRAWAL:approval_position={at}")
            continue
        named.append((by, found[1]))
    #: ⚠⚠ **THE REGIME IS THE APPROVAL'S, NOT THE WITHDRAWAL'S**.
    #: v2 read it off the withdrawals, and a measurement showed what that
    #: costs: a proposal whose ONLY withdrawal named a position resolving to
    #: nothing reported `post-boundary-unnamed` — a label saying the legacy
    #: rule had been applied to a post-boundary approval, when in truth NO rule
    #: had been applied to anything, because an invalid reference voids nothing.
    #: *A label is read by people who will not re-derive it*, so a label that
    #: describes the wrong record is worse than none.
    #:
    #: ⚠⚠ **AND IT IS READ FROM THE SEALED SHAPE, NOT FROM THE STATED
    #: BOUNDARY.** An approval either carries its own `chain_position` or it
    #: does not, and that field is inside the signed payload; the boundary is a
    #: claim the export's header makes about the deployment. The specification
    #: says the derived value decides over the stated one for the order, and
    #: the same reasoning holds here. The boundary remains REQUIRED — a reader
    #: that has not been shown it refuses the verdict — but what it
    #: authorises is reading the shape, not overriding it.
    #:
    #: ⓘ Where the two DISAGREE (a sealing approval before the stated boundary,
    #: or an old-shape approval after it) this reader honours the shape and
    #: reports nothing. That is a finding nobody has ordered; it is named for
    #: a ruling rather than invented here.
    sealing = [r for r in counted_approvals
               if isinstance(r.payload.get("chain_position"), int)
               and not isinstance(r.payload.get("chain_position"), bool)]
    regime = "+".join(
        part for part, present in
        (("named", bool(sealing)),
         ("pre-boundary", len(sealing) < len(counted_approvals)))
        if present)
    #: ⚠ stated only where there is a withdrawal for it to be ABOUT: a proposal
    #: nobody withdrew was read under no withdrawal rule, and labelling it
    #: would put a regime on every verdict in every export ever read.
    if not (withdrawals or named or invalid):
        regime = ""
    #: ⚠ The approvals' model limb, second arm: every `model_id` the chain itself names
    model_ids = frozenset(
        identity["model_id"] for r in chain.of_kind(MODEL_EXCHANGE_KIND)
        if isinstance(identity := r.payload.get("model_identity"), Mapping)
        and isinstance(identity.get("model_id"), str))
    executions = [r.payload for r in chain.of_kind(TOOL_KIND)
                  if r.record == "execution"]
    matter_by_proposal = {r.digest: r.payload.get("matter")
                          for r in chain.of_kind(TOOL_KIND) if r.record == "proposal"}
    from .rule_table import Facts as _F

    class _Cite:
        __slots__ = ("decision", "used_ok", "sealed_position", "row_rank",
                     "approved_matter")

        def __init__(self, row):
            self.decision = row.payload.get("decision")
            self.sealed_position = row.payload.get("chain_position")
            self.row_rank = row.order_index
            self.approved_matter = matter_by_proposal.get(
                row.payload.get("proposal_hash"))
            self.used_ok = any(
                e.get("verdict_sha256") == row.digest
                and e.get("proposal_sha256") == row.payload.get("proposal_hash")
                and e.get("outcome") == "ok" for e in executions)

    #: ⚠ `field_source_for(proposal_payload, verdict_payload)` may answer with
    #: a source for this act's fields, or `None` to read the sealed body as
    #: usual. `Facts` is frozen, so the choice is made HERE — at construction
    #: — and cannot be attached to a fact already built.
    source = None
    if field_source_for is not None:
        source = field_source_for(proposal.payload, verdict.payload)
    return _F(
        field_source=source,
        proposal=proposal.payload,
        proposal_hash=proposal.digest,
        position=position,
        arguments=(bodies or {}).get(sealed),
        #: ⚠ The declarations and grants that GOVERNED at the verdict (`governing_view`).
        declarations=tuple(d.payload for d in governing_view(chain, cut).of_kind(DECLARATION_KIND)),
        grants={g.digest: g.payload for g in governing_view(chain, cut).of_kind(GRANT_KIND)
                if g.signature_verified is True},
        revocations=tuple(r.payload for r in chain.of_kind(REVOCATION_KIND)
                          if r.signature_verified is True
                          and before_the_verdict(r)),
        approvers=approvals,
        withdrawals=withdrawals,
        withdrawals_named=tuple(named),
        withdrawal_regime=regime,
        withdrawals_invalid=tuple(invalid),
        #: ⚠ from the SAME list the approvers were counted from.
        approvals_seal_positions=bool(sealing),
        model_ids=model_ids,
        controls=tuple((request, r.payload.get("passed") is True)
                       for r in chain.of_kind(CONTROL_KIND)
                       if before_the_verdict(r)
                       and isinstance(request := r.payload.get("request_id"), str)),
        materialisations=tuple(
            (request, artefact, content, r.order_index)
            for r in chain.of_kind(MATERIALISED_KIND)
            if isinstance(request := r.payload.get("request_id"), str)
            and isinstance(artefact := r.payload.get("artefact_id"), str)
            and isinstance(content := r.payload.get("content_hash"), str)),
        citations=tuple(_Cite(r) for r in chain.of_kind(VERDICT_KIND)),
        #: ⚠⚠ The matter declaration, **BOUNDED BY THE CUT**.
        #: The resolver bounds a declaration by the position it STATES; this
        #: bounds it by the position it ARRIVED at. Both are needed, and for
        #: different reasons: the kernel sealing this verdict could only read
        #: declarations already on its chain, so a declaration landing later
        #: with a backdated `effective_chain_position` would — read from the
        #: whole export — make this reader refuse a verdict that was right when
        #: it was sealed, and report it as the record's fault.
        #:
        #: ⚠ Read by `record`, from the SEALED payload. A matter declaration
        #: shares its envelope kind with proposals, approvals and executions;
        #: nothing here may take one for another.
        matter_declarations=tuple(
            (r.payload.get("matter"), r.payload.get("supersedes_matter"),
             r.payload.get("declared_by"),
             r.payload.get("effective_chain_position"))
            for r in chain.of_kind(TOOL_KIND)
            if r.record == MATTER_DECLARATION_RECORD
            and before_the_verdict(r)
            and isinstance(r.payload.get("declared_by"), str)),
        #: ⚠ who ran what, so a principal cannot declare their own run
        #: superseded. Bounded by the same cut and for the same reason — a
        #: proposal recorded after this verdict would EXCUSE a declaration the
        #: kernel counted, and the reader would permit where the record refused.
        matter_invokers=tuple(
            (r.payload["matter"], r.payload["invoked_by"])
            for r in chain.of_kind(TOOL_KIND)
            if r.record == "proposal" and before_the_verdict(r)
            and isinstance(r.payload.get("matter"), str)
            and isinstance(r.payload.get("invoked_by"), str)),
        #: ⚠ the document's own scope declaration, passed through so
        #: `current` can fail closed on it. Nothing else reads it.
        scoped_to_request=chain.scoped_to_request,
    )


#: ⚠ The kinds a re-evaluation READS as evidence — and so the kinds whose
#: unverifiability it must report rather than absorb. The
#: act ladder's own records are not here: it checks its own signatures.
#: ⚠⚠ the regime-boundary record is evidence too, and of a kind this
#: list can name directly — unlike the matter declaration below, which shares an
#: envelope kind with records the act ladder checks for itself. An unverifiable
#: boundary record must not be read as absent: absence makes a reader refuse the
#: verdicts that need it, while a FORGED boundary would make it apply the wrong
#: withdrawal rule and answer confidently.
#: ⚠ The rule-admission record is EVIDENCE too — it decides which grants and declarations a
#: verdict was reached under — so it joins the kinds an unverifiable record makes a verdict unreachable for, as the
#: kernel's export carries it in its authority closure (`AUTHORITY_RECORD_KINDS`, the pair `AGREEMENTS` names).
_EVIDENCE_KINDS = (GRANT_KIND, REVOCATION_KIND, DECLARATION_KIND,
                   BOUNDARY_RECORD_KIND, ADMISSION_KIND)

#: ⚠⚠ **A KIND IS NOT ENOUGH FOR THE MATTER DECLARATION.** A matter declaration is
#: evidence a re-evaluation reads — it is what `current` reads — but its
#: envelope kind is the one every proposal, approval and execution carries, and
#: those the act ladder checks for itself. So the evidence is named as the PAIR
#: (kind, `record`), and only that pair is added.
#:
#: ⚠ Why it must be reported rather than absorbed: a declaration whose bytes no
#: key verifies, read as absent, would quietly restore a superseded run to
#: currency — *the one direction in which a gap must never resolve.*
_EVIDENCE_RECORDS: tuple[tuple[str, str], ...] = (
    (TOOL_KIND, MATTER_DECLARATION_RECORD),)


#: ⚠⚠ **EVIDENCE WHOSE UNVERIFIABILITY MATTERS WHEREVER IT SITS**.
#: Every other kind of evidence is bounded by the verdict's own rank — a record
#: that arrived later was not read by the verdict and cannot be held against it.
#: A regime-boundary record is different in kind: **it is not an
#: event in the act's history but a standing fact about the deployment**, which
#: is why its VALUE is read chain-wide. So a boundary record no key verifies is
#: a defect in the document however late it sits, and a reader that bounded it
#: would name the absent field on some chains and the unverified record on
#: others for one and the same fault.
_STANDING_EVIDENCE_KINDS: tuple[str, ...] = (BOUNDARY_RECORD_KIND,)


def _is_evidence(r: ExportedRecord) -> bool:
    return (r.envelope_kind in _EVIDENCE_KINDS
            or (r.envelope_kind, r.record) in _EVIDENCE_RECORDS)


def _evidence_name(r: ExportedRecord) -> str:
    """What an UNREACHABLE names — the kind, and the record kind where the kind
    alone would not tell a reader which record was not verified."""
    if (r.envelope_kind, r.record) in _EVIDENCE_RECORDS:
        return f"{r.envelope_kind}/{r.record}"
    return str(r.envelope_kind)


def reevaluate_chain(chain: ExportedChain, *,
                     bodies: Mapping[str, bytes] | None = None,
                     field_source_for: Any = None,
                     approval_identity_boundary: Any = None):
    """Every sealed verdict in an export, re-derived and compared.

    ⚠ **A DISAGREEMENT IS A FINDING AND NEVER A FIX.** This reports; it changes
    nothing and it reaches no decision about an act.
    """
    from .rule_table import (AGREES, DISAGREES, INPUT_DIGEST_CONSTRUCTIONS,
                             INPUT_DIGEST_VERSION_UNKNOWN, UNREACHABLE_INPUT,
                             Agreement, EvaluationUnreachable, evaluate)

    #: ⚠⚠ **THE EXPORT'S OWN BOUNDARY, WHEN A CALLER SUPPLIED NONE**.
    #: The `/2` document carries it, and the first reading left every caller to fetch
    #: it and hand it back — so the public `assess_chain`, which could not be
    #: given it at all, re-evaluated every chain as though no boundary existed
    #: and read **every act on every position-sealing chain as UNREACHABLE.**
    #: That was found end to end, past a green battery, because the vectors
    #: called this function directly and no corpus held such a chain.
    #:
    #: ⚠ One place, deliberately: a fallback written at each entry point is a
    #: fallback that will be forgotten at the next one — which is the whole
    #: shape of this finding.
    boundary = (approval_identity_boundary
                if approval_identity_boundary is not None
                else getattr(chain, "approval_identity_boundary", None))

    out = []
    for verdict in chain.of_kind(VERDICT_KIND):
        recorded = (str(verdict.payload.get("decision")),
                    str(verdict.payload.get("reason_code")),
                    str(verdict.payload.get("input_digest")))
        #: ⚠⚠ **AN UNVERIFIED VERDICT IS `UNREACHABLE`, NOT AGREED AND NOT
        #: DISAGREED** (*missing or unverifiable evidence
        #: never yields AUTHORISED, UNAUTHORISED or DISAGREES*). This ladder
        #: read no signature at all — unlike the act ladder, which has refused
        #: an unverified verdict. So a record edited after sealing
        #: was re-derived and then AGREED or DISAGREED with on its merits, as
        #: though the bytes were still the ones somebody signed.
        #:
        #: ⚠ `is not True` and not `is False`: an export read with no key
        #: directory verified NOTHING, and a reader that treated "not checked"
        #: as "fine" would answer loudest exactly where it knows least.
        if verdict.signature_verified is not True:
            out.append(Agreement(verdict.digest, UNREACHABLE_INPUT,
                                 "this verdict's own signature did not verify",
                                 recorded))
            continue
        #: ⚠⚠ **UNVERIFIABLE EVIDENCE IS NAMED, NOT DROPPED**
        #: `facts_for` filters grants and revocations by
        #: `signature_verified is True` — so an unsigned grant VANISHED, the
        #: invoker was found to hold nothing, and the re-derivation REFUSED a
        #: verdict that had permitted. The export's own defect was reported as
        #: a disagreement with the record: the one substitution a verifier must
        #: never make. A reader that cannot verify a grant does not know whether
        #: it would have mattered, so it must say so and stop.
        #:
        #: ⚠ Bounded by this verdict's own cut: a record that lands
        #: after the verdict was never part of what it was reached on, so an
        #: unverifiable one there cannot make it unreachable either.
        #: ⚠⚠ **THE ABSENT LIMB.** A verdict names the rule set
        #: it applied and the grant chain it relied on. When the export does not
        #: CARRY one of them, this re-derived the verdict against whatever table
        #: was current and whatever grants were present — and then reported the
        #: difference as a disagreement with the record. The evidence the record
        #: names is either here or the answer is UNREACHABLE naming it.
        named_rule_set = verdict.payload.get("rule_set_hash")
        if isinstance(named_rule_set, str) and named_rule_set:
            declared = {d.payload.get("rule_set_hash")
                        for d in chain.of_kind(DECLARATION_KIND)}
            if named_rule_set not in declared:
                out.append(Agreement(
                    verdict.digest, UNREACHABLE_INPUT,
                    "the export carries no declaration of the rule set this "
                    "verdict names: rule_set_hash", recorded))
                continue
        named_grants = verdict.payload.get("grant_chain_hashes")
        if isinstance(named_grants, (list, tuple)):
            held = {g.digest for g in chain.of_kind(GRANT_KIND)}
            if any(isinstance(h, str) and h not in held for h in named_grants):
                out.append(Agreement(
                    verdict.digest, UNREACHABLE_INPUT,
                    "the export does not carry a grant this verdict's own "
                    "chain names: grant", recorded))
                continue
        unverifiable = next(
            (r for r in chain.records
             if _is_evidence(r)
             and (r.order_index < verdict.order_index
                  or r.envelope_kind in _STANDING_EVIDENCE_KINDS)
             and r.signature_verified is not True), None)
        if unverifiable is not None:
            out.append(Agreement(
                verdict.digest, UNREACHABLE_INPUT,
                "the export carries evidence this verdict was reached on that "
                f"no key verifies: {_evidence_name(unverifiable)}", recorded))
            continue
        facts = facts_for(verdict, chain, bodies=bodies,
                          field_source_for=field_source_for)
        if facts is None:
            out.append(Agreement(verdict.digest, UNREACHABLE_INPUT,
                                 "the export does not carry this verdict's "
                                 "sealed proposal, or its position", recorded))
            continue
        #: ⚠⚠ **AN APPROVAL THAT SEALS A POSITION NEEDS A
        #: READABLE BOUNDARY.** Without it this reader holds both withdrawal
        #: rules and no way to choose which governs a given approval — so it
        #: says so and stops, naming the record it has not been shown, rather
        #: than picking the rule that happens to suit the records in front of
        #: it. *Never infer a missing fact*.
        #:
        #: ⚠⚠ **SCOPED TO THE APPROVALS THIS VERDICT COUNTS**.
        #: v2 asked the question of the CHAIN, so one sealing
        #: approval anywhere made every verdict on it UNREACHABLE — including
        #: verdicts whose own approvals were all of the old shape and could be
        #: read with no boundary at all. It was measured, and the
        #: legacy control was already asserting the narrow rule chain-wide:
        #: *an export owes a boundary only where a reading needs one.*
        #:
        #: ⚠ It runs AFTER `facts_for` deliberately — the facts are what know
        #: which approvals count, and a guard that recomputed that would be a
        #: second answer to the question it is guarding.
        if boundary is None and facts.approvals_seal_positions:
            out.append(Agreement(
                verdict.digest, UNREACHABLE_INPUT,
                "an approval this verdict counts seals its own position and "
                "the export carries no approval_identity_boundary",
                recorded, findings=(APPROVAL_IDENTITY_BOUNDARY_ABSENT,)))
            continue
        #: ⚠⚠ the verdict names the construction its
        #: digest was computed under; ABSENT means 1. One this reader does not
        #: hold is UNREACHABLE and named, never recomputed under the nearest.
        version = verdict.payload.get("input_digest_version", 1)
        if isinstance(version, bool) or version not in INPUT_DIGEST_CONSTRUCTIONS:
            out.append(Agreement(
                verdict.digest, UNREACHABLE_INPUT,
                f"the verdict's input_digest_version {version!r} names no "
                f"construction this reader holds "
                f"({sorted(INPUT_DIGEST_CONSTRUCTIONS)})",
                recorded, findings=(INPUT_DIGEST_VERSION_UNKNOWN,)))
            continue
        try:
            got = evaluate(facts, input_digest_version=version)
        except EvaluationUnreachable as exc:
            #: ⚠ the SUBJECT comes from the resolver, which is the only
            #: place that knows whose gap it is. It is `the record` for every
            #: gap that existed before request-scoped documents, so this sentence is unchanged
            #: for them; a request-scoped document names itself.
            out.append(Agreement(verdict.digest, UNREACHABLE_INPUT,
                                 f"{exc.absent_from} carries no {exc.field} "
                                 "for this act", recorded))
            continue
        #: ⚠ the regime this reading applied, and any invalid
        #: reference — reported beside the outcome they did not change.
        found = tuple(
            x for x in ((f"WITHDRAWAL-REGIME:{facts.withdrawal_regime}",)
                        if getattr(facts, "withdrawal_regime", "") else ())
            ) + tuple(getattr(facts, "withdrawals_invalid", ()) or ())
        rederived = (got.decision, got.reason_code, got.input_digest)
        #: ⚠⚠ **`input_digest` IS REPORTED AND DOES NOT DECIDE** (the specification
        #: §7: it is not part of verification). It was compared, so a record
        #: that carried a zeroed or differently-derived digest read as
        #: `DISAGREES` while its DECISION and REASON agreed exactly — a verifier
        #: contradicting a verdict it had just reproduced. It stays in the
        #: reported pair as evidence, which is where a figure nobody verifies
        #: belongs.
        same = rederived[:2] == recorded[:2] and (
            got.rule_set_hash == str(verdict.payload.get("rule_set_hash"))
            or not got.rule_set_hash)
        out.append(Agreement(verdict.digest, AGREES if same else DISAGREES,
                             "" if same else "the record's verdict and this "
                             "re-evaluation differ", recorded, rederived,
                             findings=found))
    return tuple(out)


def assess_chain(chain: ExportedChain, *,
                 bodies: Mapping[str, bytes] | None = None,
                 field_source_for: Any = None,
                 approval_identity_boundary: Any = None) -> Assessment:
    """Every execution record in an export, each with its own answer.

    ⚠⚠ **THE TWO LADDERS ARE NO LONGER INDEPENDENT, BY INSTRUCTION**
    (*an act is never stronger than its verdict*). The
    re-evaluation runs ONCE here and its outcomes are handed to each act, so an
    act cannot be AUTHORISED on a verdict that does not re-derive.

    ⚠ `bodies` and `field_source_for` are what the re-evaluation needs to reach
    a verdict at all; without them every verdict is UNREACHABLE and so is every
    act, which is the honest answer for a caller that supplied neither.

    ⚠⚠ **`approval_identity_boundary` IS LAST, AND USUALLY NEEDS NO CALLER**.
    A chain read from a `/2` export carries the
    boundary the export stated, and the re-evaluation reads it from there — so
    this argument is for a caller holding one from somewhere else, not a thing
    an integrator must learn. It was absent in v2, and *a parameter a reader
    cannot pass is a rule a reader cannot satisfy*: every act on every chain
    whose approvals sealed a position came back UNREACHABLE.
    """
    acts = tuple(r for r in chain.of_kind(TOOL_KIND) if r.record == "execution")
    #: ⚠ resolved HERE, where `UNREACHABLE_INPUT` is in scope — `rule_table` is
    #: imported inside the function that needs it, to keep the two modules from
    #: importing each other.
    from .rule_table import DISAGREES, UNREACHABLE_INPUT
    agreements = reevaluate_chain(chain, bodies=bodies,
                                  field_source_for=field_source_for,
                                  approval_identity_boundary=approval_identity_boundary)
    unreachable = frozenset(a.verdict_hash for a in agreements
                            if a.outcome == UNREACHABLE_INPUT)
    disagreeing = frozenset(a.verdict_hash for a in agreements
                            if a.outcome == DISAGREES)
    return Assessment(results=tuple(
        _assess_one(a, chain, unreachable, disagreeing) for a in acts),
                      order_provenance=chain.order_provenance,
                      missing_kinds=chain.missing_kinds)

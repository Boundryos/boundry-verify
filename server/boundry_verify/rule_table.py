"""The rule table, re-evaluated from the record.

Given an exported chain, this re-derives each sealed verdict's **decision**, its
**reason code** and its **`input_digest`**, and says whether the record's own
verdict agrees. It is a SECOND implementation of the kernel's evaluation, over
vocabulary v1's ten table forms, written to the same rules and sharing no code
with the kernel.

⚠⚠ **THE INPUT THE RECORD DOES NOT CARRY, MEASURED FIRST.** Five forms read the
act's **clear arguments** (`one_of`, `each_of`, `distinct_from`, `limit`, and
`role_recorded`'s principal field). The chain seals only `arguments_sha256`, and
**nothing in the kernel persists those bytes**: the tool seam is handed them at
act time, checks the hash, and the record keeps the hash alone. So those forms
are re-evaluable only when the export supplies the bytes in its content-addressed
`bodies` map, where this module **verifies them against the sealed hash before
reading a single field**. Without them the answer is `UNREACHABLE` naming the
field — never `DISAGREES`, because *a verifier that called a missing input a
disagreement would accuse the record of the export's gap.*

⚠ `input_digest` IS reproducible without them: it covers `arguments_sha256` (the
hash, not the bytes), the sealed context and matter, the matter's controls and
output map, the approvers and the grant chain — every one of them on the record.

## Which approvals COUNT

An approval counts only if its approver **does not name a model** and **holds a
grant in force at the APPROVAL'S OWN POSITION covering the act's class**. Both
limbs are re-implemented here, and the model limb has two arms, as the rule does:

* the `model:` prefix — decidable from the approval record alone;
* equality with the model actually in play — which this verifier reads from the
  chain's own `compiler.model_exchange_sealed` records, so **both arms are
  available to a stranger** and neither needs a model handed over.

⚠ **NOTHING HERE IS IMPORTED FROM THE KERNEL**: the canonical form,
the hashes, the glob matcher and the scope algebra are this package's own or the
standard library's.

**What this module does NOT do**: it reaches no decision about an act. It
compares two evaluations of one record. The ladder that decides whether an act
was authorised is `authorisation.py`, which calls this.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, Mapping, Sequence

from .canonical_form import content_hash

__all__ = ["AGREES", "DISAGREES", "FIELD_ABSENT", "FIELD_UNREADABLE",
           "FIELD_VALUE", "UNREACHABLE_INPUT", "Evaluation", "Facts",
           "Agreement", "evaluate", "input_digest", "rule_set_hash",
           "one_of_list_hash", "FORM_NAMES", "TABLE_CODES", "names_a_model",
           "qualified_approvers", "MODEL_PRINCIPAL_PREFIX"]

#: ⚠ The prefix the kernel uses for a model identity, as a LITERAL because this
#: package may not import the kernel that binds it.
MODEL_PRINCIPAL_PREFIX = "model:"

AGREES = "AGREES"
DISAGREES = "DISAGREES"
UNREACHABLE_INPUT = "UNREACHABLE-INPUT"

#: ⚠ What a field source may answer when `evaluate` asks it for one field
#: (`Facts.field_source`). The THREE answers are not two: a field the source
#: does not carry is `FIELD_ABSENT` — **UNREACHABLE naming it** — while a
#: field it carries unreadably is `FIELD_UNREADABLE`, a refusal. Collapsing
#: them would turn "the reader cannot see this" into "the act broke a rule",
#: which is the one substitution a verifier must never make.
FIELD_VALUE = "value"
FIELD_ABSENT = "absent"
FIELD_UNREADABLE = "unreadable"

PERMIT = "PERMIT"
REFUSE = "REFUSE"
ROOT = "ROOT"

#: The table forms of vocabulary v1. ⚠ `current` was held unruled until the
#: chain held a record it could read; the matter declaration is one, so every form here has
#: a resolver that reads the record.
FORM_NAMES: tuple[str, ...] = (
    "one_of", "each_of", "declared_tools", "distinct_from", "role_recorded",
    "controls_clear", "cites_verdict", "current",
)

#: The evaluator's own refusal codes, as the record spells them.
TABLE_CODES: dict[str, str] = {
    "NO-RULE": "no rule set is in force for the act's class, or no row applies",
    "TABLE-CONTEXT-ABSENT": "a per-context row exists and the proposal sealed no context",
    "TABLE-FIELD-UNREADABLE": "a field a row reads is absent or of the wrong type",
    "TABLE-SCOPE-NOT-HELD": "the invoker holds the class through no one chain",
    "TABLE-RECORD-INCONSISTENT": "a used permit's sealed position contradicts the record",
    "PREDICATE-UNEVALUATED": "the row names a form with no ruled resolver",
    "EMPTY-LIST-FIELD": "each_of over an empty list is vacuously true and must not permit",
}


#: ⚠⚠ **THE TWO SUBJECTS A `carries no …` SENTENCE MAY HAVE**,
#: spelled once so a reader cannot be handed a third by a typo. The first is
#: the default and is what every gap before request-scoped documents was; the second is the one
#: case where the gap belongs to the DOCUMENT and the record is blameless.
_FROM_RECORD = "the record"
_FROM_SCOPED_DOCUMENT = "this request-scoped document"


class _RowRefused(Exception):
    def __init__(self, code: str, field_: str) -> None:
        super().__init__(code)
        self.code, self.field = code, field_


class _InputAbsent(Exception):
    """⚠ The record does not carry an input this row reads — not a refusal.

    ⚠⚠ `absent_from` NAMES WHOSE GAP IT IS, and it is LAST and
    keyword-only, so every existing raise keeps its sentence
    byte-for-byte. Until request-scoped documents there was only one answer — the record — and
    the reader said so in those words. A **request-scoped document** can now be
    the thing that cannot answer, and reporting that as *the record carries no
    …* would accuse an honest record of the export's limitation, which is the
    whole reason this is `_InputAbsent` and not `_RowRefused`.
    """

    def __init__(self, field_: str, *, absent_from: str = _FROM_RECORD) -> None:
        super().__init__(field_)
        self.field, self.absent_from = field_, absent_from


class EvaluationUnreachable(Exception):
    """No verdict can be re-derived, and the record is not at fault.

    ⚠ `absent_from` as above, carried across the boundary in `evaluate` so the
    reader's sentence is the one the resolver chose rather than one the reader
    guessed.
    """

    def __init__(self, field_: str, *, absent_from: str = _FROM_RECORD) -> None:
        super().__init__(field_)
        self.field, self.absent_from = field_, absent_from


@dataclass(frozen=True)
class Facts:
    """Everything one re-evaluation reads, all of it from the export."""

    proposal: Mapping[str, Any]
    proposal_hash: str
    position: int
    #: the clear arguments, or `None` when the export does not carry them
    arguments: bytes | None = None
    declarations: tuple[Mapping[str, Any], ...] = ()
    grants: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    revocations: tuple[Mapping[str, Any], ...] = ()
    #: ⚠ `(the approving principal, the position of its approval record)`
    approvers: tuple[tuple[str, int], ...] = ()
    #: ⚠⚠ `(the withdrawing principal, the position of its withdrawal)`.
    #: **THE POSITION IS THE WHOLE POINT**: a withdrawal voids
    #: that approver's approvals recorded BEFORE it, and *a later approval by the
    #: same approver counts again*. The kernel's own limb carries no position and
    #: so drops the principal entirely — it cannot count a re-approval at all.
    withdrawals: tuple[tuple[str, int], ...] = ()
    #: ⚠⚠ `(principal, the RANK of the approval it names)`,
    #: for a withdrawal that named one. **Additive beside `withdrawals` and not
    #: a replacement**: the unnamed form's reading is the specification's and is
    #: what the blind round's replay is measured against, so it does not move.
    #: The named form voids exactly ONE approval and nothing else.
    withdrawals_named: tuple[tuple[str, int], ...] = ()
    #: ⚠ which regime this proposal's withdrawals were read under — reported to
    #: a reader rather than inferred by one.
    withdrawal_regime: str = ""
    #: ⚠ every withdrawal whose reference named no
    #: approval of the withdrawer's — surfaced to a caller, not swallowed.
    withdrawals_invalid: tuple[str, ...] = ()
    #: ⚠ every `model_id` the chain's own model-exchange records name,
    #: so the model limb's second arm is decidable from the record
    model_ids: frozenset[str] = frozenset()
    controls: tuple[tuple[str, bool], ...] = ()
    materialisations: tuple[tuple[str, str, str, int], ...] = ()
    citations: tuple[Any, ...] = ()
    #: ⚠⚠ **AN ALTERNATIVE SOURCE FOR THE ACT'S FIELDS, OR `None`.** When set,
    #: the rows' fields are read from it and the sealed body is not read at
    #: all. A deployment whose export carries its fields by a construction
    #: this package does not implement supplies one; **this package never
    #: does and ships no source**, so the default path is unchanged — the
    #: body, checked against `arguments_sha256` before a field is read.
    #: It answers one method, `read(name) -> (tag, value)`, tagged with the
    #: `FIELD_*` constants above.
    field_source: Any = None
    #: ⚠⚠ whether any approval **this verdict counts**
    #: seals its own position. The missing-boundary refusal keys on THIS and
    #: not on the chain, because the two are different questions and v2 asked
    #: the wrong one: one approval sealing a position anywhere on a chain made
    #: every verdict on it UNREACHABLE, including verdicts whose own approvals
    #: were all of the old shape and needed no boundary to be read. That
    #: was measured.
    #:
    #: ⚠ Set by `facts_for`, from the same filter that resolves the named
    #: withdrawals — so the question "which approvals count here?" is answered
    #: ONCE and the refusal cannot drift from the reading it guards.
    #: ⚠ LAST, so every existing construction keeps its meaning.
    approvals_seal_positions: bool = False
    #: ⚠⚠ `(the run declared, the run it supersedes or `None`, the
    #: declarer, the position it holds from)` for every `matter_declaration` on
    #: the export, read from the SEALED payload. **A run is superseded by one of
    #: these and by nothing else**: absence is not evidence of supersession, and
    #: a later proposal on the same run is not either.
    #: ⚠ LAST, so every existing construction keeps its meaning.
    matter_declarations: tuple[tuple[Any, Any, Any, Any], ...] = ()
    #: ⚠ `(the run a proposal sealed, the principal who invoked it)`.
    #: `current` needs it for one reason — **a principal cannot declare their
    #: own run superseded** — and without it a second principal on the same run
    #: would slip past. ⚠ LAST, so every existing construction keeps its meaning.
    matter_invokers: tuple[tuple[Any, Any], ...] = ()
    #: ⚠⚠ the request this DOCUMENT declares itself scoped to, or
    #: `None` for a document that claims the whole chain. `current` is the only
    #: form that reads it, and it reads it to **fail closed**: a document that
    #: holds one request's rows cannot show that every `matter_declaration` for
    #: a run is carried, and absence of a declaration would otherwise be read
    #: as *not superseded*. ⚠ LAST, so every existing construction keeps its meaning.
    scoped_to_request: Any = None


@dataclass(frozen=True)
class Evaluation:
    """One re-derived verdict."""

    decision: str
    reason_code: str
    input_digest: str
    rule_set_hash: str
    action_class: str


@dataclass(frozen=True)
class Agreement:
    """Whether the record's verdict and this re-evaluation agree, and on what."""

    verdict_hash: str
    outcome: str
    detail: str = ""
    recorded: tuple[str, str, str] | None = None
    rederived: tuple[str, str, str] | None = None
    #: ⚠⚠ what the reading FOUND, beside what it decided —
    #: the withdrawal regime it applied, and any `INVALID-WITHDRAWAL`. These
    #: change no outcome, which is exactly why they need somewhere to be said:
    #: a reader told only the outcome cannot tell which rule produced it.
    findings: tuple[str, ...] = ()

    def summary(self) -> str:
        head = f"{self.verdict_hash[:16]}…: {self.outcome}"
        if self.outcome == DISAGREES:
            head += f" — recorded {self.recorded} · re-derived {self.rederived}"
        return head + (f" · {self.detail}" if self.detail else "")


# ── the shared constructions, re-implemented ───────────────────────────────

def _as_entries(allowed: Any) -> list[dict[str, str]]:
    if not isinstance(allowed, Sequence) or isinstance(allowed, (str, bytes)):
        raise _RowRefused("TABLE-FIELD-UNREADABLE", "one_of_list")
    out = []
    for entry in allowed:
        if not isinstance(entry, Mapping) or set(entry) != {"kind", "value"}:
            raise _RowRefused("TABLE-FIELD-UNREADABLE", "one_of_list")
        kind, value = entry["kind"], entry["value"]
        if kind not in ("EXACT", "PATTERN") or not isinstance(value, str) or not value:
            raise _RowRefused("TABLE-FIELD-UNREADABLE", "one_of_list")
        out.append({"kind": kind, "value": value})
    return out


def one_of_list_hash(allowed: Any) -> str:
    """The content hash of a permitted list, kind and order covered."""
    return content_hash(_as_entries(allowed))


def _one_of(value: Any, allowed: Any) -> bool:
    """`EXACT` is byte equality (a `*` is a literal); `PATTERN` is
    `fnmatchcase` over the WHOLE value. At least one entry, and no negation."""
    entries = _as_entries(allowed)
    if not isinstance(value, str):
        return False
    for entry in entries:
        if entry["kind"] == "EXACT":
            if value == entry["value"]:
                return True
        elif fnmatchcase(value, entry["value"]):
            return True
    return False


def rule_set_hash(rule_set: Any) -> str:
    """The hash a declaration carries for its table."""
    return content_hash(rule_set)


def _input_digest_v1(facts: Facts, chain: Sequence[str]) -> dict[str, Any]:
    """Version 1, the record's construction for every verdict that carries no
    `input_digest_version` (every verdict sealed before input digest version 2).

    ⚠ The clear arguments are NOT in it; their sealed HASH is. That is why this
    figure is reproducible from an export that carries no argument bytes.
    """
    matter = facts.proposal.get("matter")
    return {
        "arguments_sha256": facts.proposal.get("arguments_sha256"),
        "context": facts.proposal.get("context"),
        "matter": matter,
        "controls": [passed for request, passed in facts.controls
                     if request == matter],
        "outputs": [[k, v] for k, v in
                    sorted(_outputs_as_of(facts.materialisations, matter,
                                          facts.position).items())],
        #: ⚠ The rule on which approvals count did not move this figure: it carries the approvals the chain
        #: HOLDS, which is what the evaluation read.
        "approvers": sorted(principal for principal, _at in facts.approvers),
        "grant_chain_hashes": list(chain),
    }


def _input_digest_v2(facts: Facts, chain: Sequence[str]) -> dict[str, Any]:
    """Version 2: a digest of the inputs evaluated. v1's
    keys, plus the declarations superseding this matter as of the verdict's
    position (held, not counted) and the matter's invokers — the two fact sets
    `current` consults. The record's own construction, re-implemented."""
    out = _input_digest_v1(facts, chain)
    matter = facts.proposal.get("matter")
    position = facts.position
    out["superseding_declarations"] = [] if matter is None else sorted(
        [supersedes, declared_by, at]
        for _declared, supersedes, declared_by, at in facts.matter_declarations
        if supersedes == matter and isinstance(at, int) and not isinstance(at, bool)
        and at <= position)
    out["matter_invokers"] = [] if matter is None else sorted(
        {who for ran, who in facts.matter_invokers if ran == matter})
    return out


#: ⚠⚠ **THE KERNEL'S TABLE, RE-IMPLEMENTED BY NAME**: a replay
#: recomputes each verdict under the construction it names (absent = 1). A
#: vector holds this copy equal to the kernel's policy evaluator's per version.
INPUT_DIGEST_CONSTRUCTIONS: dict[int, Any] = {1: _input_digest_v1, 2: _input_digest_v2}

#: A verdict naming a construction this reader does not hold: reported
#: UNREACHABLE, never recomputed under the nearest one.
INPUT_DIGEST_VERSION_UNKNOWN = "input-digest-version-unknown"


def input_digest(facts: Facts, chain: Sequence[str], *, version: int = 1) -> str:
    """A digest of the inputs evaluated, under the named construction.

    ⚠ The default is 1, so this published function's answer for an existing
    caller is unchanged. A replay passes the version the verdict records.
    """
    construction = INPUT_DIGEST_CONSTRUCTIONS.get(version) \
        if isinstance(version, int) and not isinstance(version, bool) else None
    if construction is None:
        raise ValueError(f"{INPUT_DIGEST_VERSION_UNKNOWN}: {version!r}")
    return content_hash(construction(facts, chain))


def _scope(payload: Mapping[str, Any]) -> dict[str, Any]:
    scope = payload.get("scope")
    if not isinstance(scope, Mapping):
        raise _RowRefused("TABLE-FIELD-UNREADABLE", "scope")
    out: dict[str, Any] = {}
    for axis in ("action_classes", "write_roots", "endpoints"):
        value = scope.get(axis, [])
        if isinstance(value, str) or not isinstance(value, Sequence):
            raise _RowRefused("TABLE-FIELD-UNREADABLE", "scope")
        out[axis] = frozenset(value)
    for limit in ("max_uses", "until_chain_position"):
        out[limit] = scope.get(limit)
    return out


def _narrows(child: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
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
    out: list[str] = []
    seen: set[str] = set()
    current: str | None = start
    while current is not None and current in grants and current not in seen:
        seen.add(current)
        out.append(current)
        parent = grants[current].get("parent_grant_hash")
        current = None if parent in (None, ROOT) else str(parent)
    return out


def covering_chains(principal: Any, required: Any, *,
                    grants: Mapping[str, Mapping[str, Any]],
                    revocations: Sequence[Mapping[str, Any]],
                    at: int) -> tuple[tuple[tuple[str, ...], Mapping[str, Any]], ...]:
    """EVERY grant chain by which `principal` holds all of `required`, in chain
    order, each with its leaf scope.

    ⚠⚠ **ONE ENUMERATION, TWO READERS**. `holds_scope`
    SELECTS from this and `authorisation`'s single-authority limb COUNTS it. A
    second loop would be a second answer to "which chains cover?" — the
    two-spellings fault, and the one this package already carries a scar from where
    two spellings of one rule disagreed on a digest.
    """
    want = frozenset({required} if isinstance(required, str) else required)
    revoked = _revoked(grants, revocations)
    qualifying: list[tuple[tuple[str, ...], Mapping[str, Any]]] = []
    for h in grants:
        g = grants[h]
        if h in revoked or g.get("grantee_principal") != principal:
            continue
        start = g.get("valid_from_chain_position")
        if not isinstance(start, int) or isinstance(start, bool) or start > at:
            continue
        try:
            scope = _scope(g)
        except _RowRefused:
            continue
        if not want <= scope["action_classes"]:
            continue
        if scope["until_chain_position"] is not None and at > scope["until_chain_position"]:
            continue
        to_root = _chain_to_root(h, grants)
        if any(link in revoked for link in to_root):
            continue
        scopes = []
        ok = True
        for link in to_root:
            try:
                scopes.append(_scope(grants[link]))
            except _RowRefused:
                ok = False
                break
        if not ok:
            continue
        if all(_narrows(c, p) for c, p in zip(scopes, scopes[1:])):
            qualifying.append((tuple(to_root), scopes[0]))
    return tuple(qualifying)


def holds_scope(principal: Any, required: Any, *,
                grants: Mapping[str, Mapping[str, Any]],
                revocations: Sequence[Mapping[str, Any]],
                at: int) -> tuple[str, ...]:
    """The grant chain by which `principal` holds all of `required`, or `().`

    ⚠ **ONE CHAIN MUST COVER ALL OF THEM**: asking once per class and accepting
    any chain for each would let two narrow grants add up to an authority neither
    confers. Nearest first, so a caller can compare it to the verdict's own.

    ⚠⚠ **WHEN MORE THAN ONE CHAIN QUALIFIES, THE NARROWEST LEAF WINS** — the
    kernel's rule, in lockstep. The note below
    recorded why that matters and it has not changed: the chain this returns is
    what a verdict carries as `grant_chain_hashes` and what `input_digest`
    covers, **so the two implementations must select the same chain or they
    agree on the decision and disagree on the digest.** What has changed is that
    both now select by a DECLARED rule instead of by the order the records
    arrived. Where the qualifying leaves have no single minimum — equal or
    mutually incomparable scopes, which the kernel's door refuses from now on
    but which a chain written earlier can still hold — the earliest recorded
    decides, in chain order, exactly as before.
    """
    qualifying = covering_chains(principal, required, grants=grants,
                                 revocations=revocations, at=at)
    if not qualifying:
        return ()
    #: ⚠ The common case first, so one grant costs nothing.
    if len(qualifying) == 1:
        return qualifying[0][0]
    #: The narrowest leaf: the one inside every qualifying leaf, itself
    #: included. Arrival order, so tied minima resolve to the earliest.
    for chain, scope in qualifying:
        if all(_narrows(scope, other) for _c, other in qualifying):
            return chain
    #: Mutually incomparable: the earliest recorded, by the same declared rule.
    return qualifying[0][0]


def names_a_model(principal: Any, model_ids: frozenset[str] = frozenset()) -> bool:
    """Does `principal` name a model rather than a party that can answer?

    Two arms, as the rule has: the `model:` prefix, and equality with a `model_id`
    the record itself names.
    """
    if not isinstance(principal, str) or not principal:
        return False
    return principal.startswith(MODEL_PRINCIPAL_PREFIX) or principal in model_ids


def qualified_approvers(facts: "Facts", asked: Any) -> tuple[str, ...]:
    """The approvals that COUNT — distinct, sorted.

    ⚠ **THE WINDOW IS READ AS OF EACH APPROVAL'S OWN POSITION; A REVOCATION IS
    READ AS OF THE EVALUATION**. An approval is given when it is given,
    so a grant that began afterwards does not back-date it — but *a revocation
    recorded before the evaluation voids a pending approval*, because a
    withdrawal says the authority should never have been relied on. The
    withdrawal reaches back; the window does not reach forward.

    ⚠ The kernel's `authority.qualified_approvals` says the same and the
    differential measures that the two agree. "Before the evaluation" is the cut
    `authorisation.facts_for` imposes: a record that lands after the
    verdict is not part of the chain the verdict was reached on.

    ⚠⚠ **`asked` IS WHAT THE CALLER ASKS FOR**: a rule row asks for the
    act's class **and its own `required_scope`**, and `holds_scope` requires **one
    chain to cover both** — two narrow grants added together confer an authority
    neither one does. The gate's plain `requires_approval` asks for the class
    alone, because there is no row to ask for anything else.
    """
    #: ⚠ the LAST withdrawal by each principal, because only a
    #: withdrawal after an approval can void it.
    #: ⚠ the named form, resolved by `facts_for` where the records are.
    named = frozenset(getattr(facts, "withdrawals_named", ()) or ())
    withdrawn_at: dict[str, int] = {}
    for principal, at in getattr(facts, "withdrawals", ()) or ():
        if at > withdrawn_at.get(principal, -1):
            withdrawn_at[principal] = at
    out: set[str] = set()
    for principal, at in facts.approvers:
        if names_a_model(principal, facts.model_ids):
            continue
        #: ⚠⚠ **BEFORE THE WITHDRAWAL, AND ONLY BEFORE IT.** An approval that
        #: came AFTER the withdrawal counts: the approver said no and then said
        #: yes, and the record holds both in that order. Voiding it too would
        #: make a withdrawal permanent, which no instrument says.
        if (principal, at) in named:
            #: ⚠ this approval by NAME — voided, and no other. A later
            #: approval by the same approver still counts, which is the whole
            #: point of giving an approval an identity.
            continue
        if at < withdrawn_at.get(principal, -1):
            continue
        if not holds_scope(principal, asked, grants=facts.grants,
                           revocations=facts.revocations, at=at):
            continue
        out.add(principal)
    return tuple(sorted(out))


def _outputs_as_of(materialisations, request: Any, position: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for recorded_request, artefact_id, content, at in materialisations:
        if recorded_request == request and at <= position:
            out[artefact_id] = content
    return out


def _current_rule_set(declarations: Sequence[Mapping[str, Any]], action_class: str,
                      *, at: int) -> tuple[Any, str] | None:
    live = [d for d in declarations
            if action_class in (d.get("action_classes") or ())
            and isinstance(d.get("effective_chain_position"), int)
            and d["effective_chain_position"] <= at]
    if not live:
        return None
    superseded = {d.get("supersedes_hash") for d in live if d.get("supersedes_hash")}
    standing = [d for d in live if d.get("rule_set_hash") not in superseded]
    if not standing:
        return None
    standing.sort(key=lambda d: (d["effective_chain_position"], str(d.get("rule_set_hash"))))
    chosen = standing[-1]
    return chosen.get("rule_set"), str(chosen.get("rule_set_hash"))


def _action_class(proposal: Mapping[str, Any]) -> str | None:
    """`tool:<name>@<version>`, derived from what the sealed proposal holds.

    ⚠⚠ **ONE DERIVATION FOR THE WHOLE READER**. This
    existed TWICE — here and in `authorisation.py` — byte-identical in logic and
    with neither calling the other. That is the fault of *one rule with two
    spellings*, and it sat undetected **because the two copies agreed**:

    > ***TWO SPELLINGS THAT AGREE ARE NOT ONE RULE. THEY ARE ONE RULE'S WORTH OF
    > EVIDENCE AND TWO RULES' WORTH OF RISK.***

    The risk was about to become real. The endpoint arm below is one, and
    an arm added to one copy and not the other would have made the act ladder and
    the re-evaluation derive **different classes for the same act** — so the
    ladder would look up a different rule set than the evaluator did. That is the
    same divergence `holds_scope` had, found earlier and recorded a few
    hundred lines above.

    ⚠ The KERNEL has its own derivation in its gate, and that
    one is deliberate and must stay: this package imports nothing from the kernel.
    The two are held together by a lockstep vector, not by
    sharing code. A test holds the same discipline for
    `holds_scope`.
    """
    #: ⚠⚠ **THE ENDPOINT ARM**. The kernel
    #: derives an outbound act's class as `endpoint:<exact url>`; this reader had
    #: only the `tool:` arm, so for such an act it derived
    #: `tool:policy_layer_hook@<hook_id>` and looked up a DIFFERENT rule set
    #: from the one the verdict was reached under — and could not have known.
    #:
    #: ⚠ The order of the arms is the kernel's, and it is the same rule stated
    #: once on each side of the independence boundary: the outbound proposal
    #: seals a `tool_identity` as well (so a reader can name the hook), and the
    #: act's class is **the endpoint it went to**, not the machinery that sent
    #: it. A lockstep vector asserts the two derivations agree.
    endpoint = proposal.get("endpoint")
    if endpoint is not None:
        if not isinstance(endpoint, str) or not endpoint:
            return None
        return f"endpoint:{endpoint}"
    identity = proposal.get("tool_identity")
    if not isinstance(identity, Mapping) or set(identity) != {"name", "version"}:
        return None
    name, version = identity.get("name"), identity.get("version")
    if not (isinstance(name, str) and name and isinstance(version, str) and version):
        return None
    return f"tool:{name}@{version}"


class _Arguments:
    """The act's arguments, read by field name only — or absent.

    ⚠ **THE BYTES ARE CHECKED AGAINST THE SEALED HASH BEFORE A FIELD IS READ.**
    A table is applied to the sealed act or to nothing.
    """

    def __init__(self, data: bytes | None, sealed_hash: Any, *,
                 source: Any = None) -> None:
        self.available = False
        self._obj: Any = None
        self._source = source
        if source is not None:
            #: ⚠ **THE BODY IS NOT READ, NOR EVEN HASHED.** A source answers
            #: for every field, so a body that disagrees with the sealed hash
            #: cannot make an honest act UNREACHABLE here — and a body that
            #: agrees cannot smuggle a field the source never answered.
            self.available = True
            return
        if data is None:
            return
        if hashlib.sha256(data).hexdigest() != sealed_hash:
            raise EvaluationUnreachable("arguments_sha256")
        self.available = True
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            parsed = None
        self._obj = parsed if isinstance(parsed, dict) else None

    def _read(self, field_: str) -> tuple[str, Any]:
        """`(tag, value)` for one field, from the source or from the body."""
        if self._source is not None:
            tag, value = self._source.read(field_)
            return (str(tag), value)
        if not self.available:
            #: ⚠ the export carries no bytes for this act
            return (FIELD_ABSENT, None)
        if self._obj is None or field_ not in self._obj:
            return (FIELD_UNREADABLE, None)
        return (FIELD_VALUE, self._obj[field_])

    def get(self, field_: str, kinds: tuple[type, ...]) -> Any:
        tag, value = self._read(field_)
        if tag == FIELD_ABSENT:
            #: ⚠ the reader cannot see this field: UNREACHABLE, never a
            #: refusal and never a disagreement
            raise _InputAbsent(field_)
        if tag != FIELD_VALUE:
            raise _RowRefused("TABLE-FIELD-UNREADABLE", field_)
        #: ⚠ The KIND rule is applied to whatever answered — the source does
        #: not get its own type discipline, or two readers would differ on
        #: what counts as a readable field.
        if isinstance(value, bool) or not isinstance(value, kinds):
            raise _RowRefused("TABLE-FIELD-UNREADABLE", field_)
        return value


# ── the ten forms ──────────────────────────────────────────────────────────

def _f_one_of(args, rule_set, facts, a, code):
    if not _one_of(a.get(args["field"], (str,)),
                   rule_set["lists"][args["list_hash"]]):
        raise _RowRefused(code, args["field"])


def _f_each_of(args, rule_set, facts, a, code):
    field_ = args["list_field"]
    elements = a.get(field_, (list,))
    if elements is None or len(elements) == 0:
        raise _RowRefused("EMPTY-LIST-FIELD", field_)
    allowed = rule_set["lists"][args["element"]["args"]["list_hash"]]
    for index, element in enumerate(elements):
        if isinstance(element, bool) or not isinstance(element, str):
            raise _RowRefused("TABLE-FIELD-UNREADABLE", f"{field_}[{index}]")
        if not _one_of(element, allowed):
            raise _RowRefused(code, f"{field_}[{index}]")


def _f_declared_tools(args, rule_set, facts, a, code):
    identity = facts.proposal.get("tool_identity") or {}
    tool = f"{identity.get('name')}@{identity.get('version')}"
    if facts.proposal.get("context") != args["context"]:
        raise _RowRefused(code, "context")
    if not _one_of(tool, rule_set["lists"][args["set_hash"]]):
        raise _RowRefused(code, f"declared_tools[{tool}]")


def _f_distinct_from(args, rule_set, facts, a, code):
    other = a.get(args["field"], (str,))
    if not other or other == facts.proposal.get("invoked_by"):
        raise _RowRefused(code, args["field"])


def _f_role_recorded(args, rule_set, facts, a, code):
    principal = a.get(args["principal"], (str,))
    if not holds_scope(principal, args["role"], grants=facts.grants,
                       revocations=facts.revocations, at=facts.position):
        raise _RowRefused(code, args["principal"])


def _f_controls_clear(args, rule_set, facts, a, code):
    matter = facts.proposal.get("matter")
    if matter is None:
        raise _RowRefused("TABLE-FIELD-UNREADABLE", "matter")
    recorded = [passed for request, passed in facts.controls if request == matter]
    if not recorded or not all(recorded):
        raise _RowRefused(code, "controls_clear")


def _f_cites_verdict(args, rule_set, facts, a, code):
    """The approval is bound to the bytes it was given over."""
    matter = facts.proposal.get("matter")
    if matter is None:
        raise _RowRefused("TABLE-FIELD-UNREADABLE", "matter")
    subject = _outputs_as_of(facts.materialisations, matter, facts.position)
    if not subject:
        raise _RowRefused(code, "cites_verdict")
    for cited in facts.citations:
        if cited.decision != PERMIT or not cited.used_ok:
            continue
        at = cited.sealed_position
        if not isinstance(at, int) or isinstance(at, bool) or at > cited.row_rank:
            raise _RowRefused("TABLE-RECORD-INCONSISTENT", "cites_verdict")
        if at > facts.position or cited.approved_matter is None:
            continue
        approved = _outputs_as_of(facts.materialisations, cited.approved_matter, at)
        if approved and approved == subject:
            return
    raise _RowRefused(code, "cites_verdict")


def _f_current(args, rule_set, facts, a, code):
    """The run this act acts on had not been superseded — **as of this
    verdict's own position**.

    ⚠⚠ **A RE-DERIVATION MAY GIVE NO OTHER ANSWER.** A declaration effective at
    a position LATER than the evaluation did not supersede anything the
    evaluation could see, so it is not consulted — the same rule
    `cites_verdict` follows for outputs. *A reading that consulted the newest
    record on the chain would move every historical verdict the moment a run
    was superseded, and would report it as a disagreement with a record that
    was right when it was sealed* — which is the one substitution a verifier
    must never make.

    ⚠ **A PRINCIPAL CANNOT DECLARE THEIR OWN RUN SUPERSEDED**: a declaration
    whose declarer invoked an act on that run is not counted. Re-implemented
    here from the rule, not imported — a divergence from the
    kernel's reading is a FINDING, which is what a second witness is for.

    ⚠ The declaring record is read by `record`, never by envelope kind alone: a
    matter declaration and a proposal share one envelope kind, and a reader that
    took every tool-exchange record for a proposal would read a declaration's
    fields off the wrong record.
    """
    #: ⚠⚠ **A REQUEST-SCOPED DOCUMENT CANNOT ANSWER THIS, AND SAYS SO**.
    #: The kit's producer selects one
    #: request's rows (`where request_id = ?`), and a `matter_declaration` is a
    #: governance act under a request of its own — so a scoped document may
    #: simply **not carry it**, and absence here would be read as *the run was
    #: never superseded.*
    #:
    #: ⚠ Measured, which is why this is `UNREACHABLE` and not a lesser note: on
    #: a chain where the kernel sealed `REFUSE` on `current`, the whole-chain
    #: export AGREES and the request-scoped export **DISAGREES** — the reader
    #: re-derives `PERMIT` and reports the record as wrong. *UNREACHABLE says
    #: `I cannot tell`; DISAGREES says `you are wrong`*, and the second is the
    #: one a verifier must never say about an honest record.
    #:
    #: ⚠ **SCOPED TO THIS ROW, NOT TO THE DOCUMENT**: only a
    #: verdict whose APPLIED rows read `current` is made unreachable by this.
    #: Every other verdict on the same scoped document reads normally, because
    #: *an export owes a fact only where a reading needs one.*
    #:
    #: ⚠ `_InputAbsent` and not `_RowRefused`: the gap is the DOCUMENT's, and a
    #: refusal here would accuse the record of the export's limitation.
    if facts.scoped_to_request is not None:
        raise _InputAbsent("matter_declarations",
                           absent_from=_FROM_SCOPED_DOCUMENT)
    matter = facts.proposal.get("matter")
    if not isinstance(matter, str):
        raise _RowRefused("TABLE-FIELD-UNREADABLE", "matter")
    ran_it = {who for ran, who in facts.matter_invokers if ran == matter}
    for _declared, supersedes, declared_by, at in facts.matter_declarations:
        if supersedes != matter:
            continue
        if not isinstance(at, int) or isinstance(at, bool) or at > facts.position:
            continue
        if declared_by in ran_it:
            continue
        raise _RowRefused(code, "current")


def _f_unevaluated(name):
    """⚠ **KEPT, AND CANON HOLDS NO FORM**. The resolver for a form
    the vocabulary declares before its semantics are ruled; `current` was the
    last one held, and its semantics are now ruled. Reached by a vector on a form the
    vector itself declares, never by holding one here."""
    def refuse(args, rule_set, facts, a, code):
        raise _RowRefused("PREDICATE-UNEVALUATED", name)
    return refuse


_FORMS = {
    "one_of": _f_one_of, "each_of": _f_each_of, "declared_tools": _f_declared_tools,
    "distinct_from": _f_distinct_from, "role_recorded": _f_role_recorded,
    "controls_clear": _f_controls_clear, "cites_verdict": _f_cites_verdict,
    "current": _f_current,
}
assert set(_FORMS) == set(FORM_NAMES), "the forms and their names disagree"


def _reason(code: str, row: int | None = None, field_: str | None = None) -> str:
    return code if row is None else f"{code}@row{row}:{field_}"


def _row(index, row, rule_set, facts, a, action_class):
    """Every check one row makes, in the record's own fixed order.

    ⚠ **THE QUALIFIED COUNT IS THIS ROW'S**: what a row asks an
    approver for is the act's class together with that row's own
    `required_scope`, so the count cannot be computed once for the table. The
    same tuple holds the INVOKER just below — one statement, read twice.
    """
    code = row["refuse_code"]
    asked = ((action_class, row["required_scope"]) if "required_scope" in row
             else (action_class,))
    if "required_scope" in row and not holds_scope(
            facts.proposal.get("invoked_by"), asked,
            grants=facts.grants, revocations=facts.revocations, at=facts.position):
        raise _RowRefused(code, "required_scope")
    for cond in row["conditions"]:
        form = _FORMS.get(cond["predicate"])
        if form is None:
            raise _RowRefused("PREDICATE-UNEVALUATED", cond["predicate"])
        form(cond["args"], rule_set, facts, a, code)
    distinct = len(qualified_approvers(facts, asked))
    if distinct < row.get("approvals_required", 1):
        raise _RowRefused(code, "approvals_required")
    limit = row.get("limit")
    if limit is not None:
        value = a.get(limit["field"], (int, float))
        if value > limit["bound"] and distinct < limit["approvals_required_above"]:
            raise _RowRefused(code, f"limit.{limit['field']}")


def evaluate(facts: Facts, *, input_digest_version: int = 1) -> Evaluation:
    """Re-derive the verdict for one sealed proposal, as of `facts.position`.

    Raises `EvaluationUnreachable` when an input the record does not carry is
    needed, naming the field; raises it too when no table is in force, because
    then the record names no rule set for a verdict to carry.
    """
    action_class = _action_class(facts.proposal)
    if action_class is None:
        raise EvaluationUnreachable("tool_identity")
    current = _current_rule_set(facts.declarations, action_class, at=facts.position)
    if current is None:
        return Evaluation(REFUSE, "NO-RULE",
                          input_digest(facts, (), version=input_digest_version), "",
                          action_class)
    rule_set, declared_hash = current
    if not isinstance(rule_set, Mapping) or not isinstance(rule_set.get("rows"), list):
        raise EvaluationUnreachable("rule_set")

    invoker = facts.proposal.get("invoked_by")
    chain = holds_scope(invoker, action_class, grants=facts.grants,
                        revocations=facts.revocations, at=facts.position)
    sealed_context = facts.proposal.get("context")
    a = _Arguments(facts.arguments, facts.proposal.get("arguments_sha256"),
                   source=getattr(facts, "field_source", None))

    decision, reason = PERMIT, PERMIT
    applicable: list[tuple[int, Mapping[str, Any]]] = []
    for index, row in enumerate(rule_set["rows"]):
        if row.get("action_class") != action_class:
            continue
        if "context" in row:
            if sealed_context is None:
                decision, reason = REFUSE, _reason("TABLE-CONTEXT-ABSENT", index,
                                                   "context")
                break
            if row["context"] != sealed_context:
                continue
        applicable.append((index, row))
    if decision == PERMIT and not applicable:
        decision, reason = REFUSE, "NO-RULE"
    if decision == PERMIT and not chain:
        decision, reason = REFUSE, _reason("TABLE-SCOPE-NOT-HELD")
    if decision == PERMIT:
        for index, row in applicable:
            try:
                _row(index, row, rule_set, facts, a, action_class)
            except _RowRefused as refused:
                decision, reason = REFUSE, _reason(refused.code, index, refused.field)
                break
            except _InputAbsent as absent:
                raise EvaluationUnreachable(
                    absent.field, absent_from=absent.absent_from) from None
    if decision == PERMIT:
        scopes = {action_class, *(row["required_scope"] for _, row in applicable
                                  if "required_scope" in row)}
        chain = holds_scope(invoker, scopes, grants=facts.grants,
                            revocations=facts.revocations, at=facts.position)
        if not chain:
            decision, reason = REFUSE, _reason("TABLE-SCOPE-NOT-HELD")
    return Evaluation(decision, reason,
                      input_digest(facts, chain, version=input_digest_version),
                      declared_hash, action_class)

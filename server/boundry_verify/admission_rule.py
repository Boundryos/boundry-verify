"""The admission rule: which grants and declarations GOVERN on a store that admits its rules.

⚠⚠ **ONE TEXT, NEVER RE-TYPED.** This file is the same rule text as the kernel's, carried with comments reduced, in
the kernel (where the evaluator, the effect gate and every admission door read the chain through it) and in the
verifier. Each host imports its OWN copy; a test holds the two copies' code identical. So it
imports the standard library only, reads plain payloads, and names neither host.

⚠ **THE RULE.** A store enters the admission regime at its FIRST VALID ADMISSION, and from then on a grant or a
declaration governs only if a valid admission record names it. A record written any other way — through an emitter
directly, by an in-process writer, before or after the regime began — is on the chain and governs nothing: no verdict
counts it, no gate reads it, no admission rests on it. A store that has never admitted anything is unchanged.

⚠ **A VALID ADMISSION** (checked in chain order, each against the admissions before it):
1. it names, by the SHA-256 of its canonical payload, an EARLIER record of the kind it says (a grant, a declaration or a
   revocation) that no earlier valid admission named;
2. the record's own principal is the admitting principal — a grant's grantor, a declaration's declarer, a revocation's
   revoker: **the admitting login is the principal of record**;
3. the admitting principal may admit there: the FIRST valid admission must be a ROOT grant (it opens the regime, and its
   admitter is its grantor); every later one needs the admitter to hold `policy.admit` at that position through a chain of
   ADMITTED grants to ROOT, each in force and none revoked.

⚠ **AN ADMISSION ADMITS A RECORD'S BYTES** (the SHA-256 of its canonical payload), not one row: a byte-identical replay of
an admitted record, emitted again at a later rank, governs because it IS the admitted record — and adds nothing, since
it carries the same authority from the same principal of record.

⚠ **REVOCATIONS ALWAYS COUNT**, admitted or not. A revocation can only take authority away, so honouring one written
around the door makes no act possible that was not possible before; refusing to honour it would let a revoked grant
govern because of how its revocation was written. Admitting a revocation records WHO revoked, for the reader.

⚠ **THE LIMIT, STATED** (as the kernel's gate states its own): the admitting principal is the one the HTTP route took from the
bearer token. A writer inside the box with the deployment's key can write an admission record naming anyone; that is
outside this rule, exactly as it is outside every record on this chain.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: ⚠ **ROLES, NOT KINDS.** This file spells no envelope kind. Each host
#: maps its own kinds to these roles when it builds the rows, and an admission record names the ROLE it admits.
GRANT = "grant"
DECLARATION = "declaration"
REVOCATION = "revocation"
ADMISSION = "admission"
ADMITTABLE: tuple[str, ...] = (GRANT, DECLARATION, REVOCATION)
ADMISSION_RECORD = "admission"
POLICY_ADMIT = "policy.admit"
ROOT = "ROOT"

#: The field of each admittable record that names its principal of record.
PRINCIPAL_FIELD: dict[str, str] = {
    GRANT: "grantor_principal",
    DECLARATION: "declaring_principal",
    REVOCATION: "revoking_principal",
}

#: Why an admission record is not valid, by name (a reader reports these; the route refuses with them first).
ADMISSION_TARGET_ABSENT = "ADMISSION-TARGET-ABSENT"
ADMISSION_TARGET_ALREADY_ADMITTED = "ADMISSION-TARGET-ALREADY-ADMITTED"
ADMISSION_PRINCIPAL_NOT_ADMITTER = "ADMISSION-PRINCIPAL-NOT-ADMITTER"
ADMISSION_BOOTSTRAP_NOT_ROOT_GRANT = "ADMISSION-BOOTSTRAP-NOT-ROOT-GRANT"
ADMISSION_NOT_HELD = "ADMISSION-NOT-HELD"
ADMISSION_RECORD_MALFORMED = "ADMISSION-RECORD-MALFORMED"

ADMISSION_RULE_CODES: tuple[str, ...] = tuple(sorted((
    ADMISSION_TARGET_ABSENT, ADMISSION_TARGET_ALREADY_ADMITTED, ADMISSION_PRINCIPAL_NOT_ADMITTER,
    ADMISSION_BOOTSTRAP_NOT_ROOT_GRANT, ADMISSION_NOT_HELD, ADMISSION_RECORD_MALFORMED,
)))


class Row:
    """One verified chain row as this rule reads it: its rank, its ROLE (the host maps its kind to one), its payload and
    the SHA-256 of its canonical payload."""

    __slots__ = ("rank", "role", "payload", "digest")

    def __init__(self, rank: int, role: str, payload: Mapping[str, Any], digest: str) -> None:
        self.rank, self.role, self.payload, self.digest = rank, role, payload, digest


class Admissions:
    """The admissions of one chain: where the regime began, and which records are admitted and from which rank."""

    def __init__(self, regime_start: int | None, admitted: Mapping[str, int],
                 invalid: tuple[tuple[int, str], ...]) -> None:
        self.regime_start = regime_start
        self.admitted = dict(admitted)
        self.invalid = invalid

    def in_force(self, at: int) -> bool:
        """Whether the regime holds for a reader at position `at` (rows of rank < `at` are what has happened)."""
        return self.regime_start is not None and self.regime_start < at

    def governs(self, row: Row, at: int) -> bool:
        """Whether this grant or declaration governs at position `at`. Revocations, and every other kind, always count."""
        if row.role not in (GRANT, DECLARATION) or not self.in_force(at):
            return True
        rank = self.admitted.get(row.digest)
        return rank is not None and rank < at


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _revoked(grants: Mapping[str, Mapping[str, Any]], revoked_named: set[str]) -> set[str]:
    """The named grants and every grant below them (a revocation takes its subtree)."""
    out = set(revoked_named)
    changed = True
    while changed:
        changed = False
        for h, g in grants.items():
            if h not in out and g.get("parent_grant_hash") in out:
                out.add(h)
                changed = True
    return out


def holds(principal: str, action_class: str, *, grants: Mapping[str, Mapping[str, Any]],
          revoked: set[str], at: int) -> bool:
    """Whether `principal` holds `action_class` at `at` through a chain of these grants to ROOT, each in force and none
    revoked."""
    for h, g in grants.items():
        if g.get("grantee_principal") != principal:
            continue
        scope = g.get("scope")
        if not isinstance(scope, Mapping) or action_class not in (scope.get("action_classes") or ()):
            continue
        link, ok, seen = h, True, set()
        while link != ROOT:
            if link in seen or link not in grants or link in revoked:
                ok = False
                break
            seen.add(link)
            node = grants[link]
            start = _int(node.get("valid_from_chain_position"))
            raw_scope = node.get("scope")
            until = raw_scope.get("until_chain_position") if isinstance(raw_scope, Mapping) else None
            if start is None or start > at or (until is not None and (_int(until) is None or at > until)):
                ok = False
                break
            link = str(node.get("parent_grant_hash"))
        if ok:
            return True
    return False


def judge(rows: Iterable[Row]) -> Admissions:
    """Every admission on the chain, judged in chain order."""
    ordered = sorted(rows, key=lambda r: r.rank)
    by_digest: dict[str, Row] = {}
    admitted: dict[str, int] = {}
    admitted_grants: dict[str, Mapping[str, Any]] = {}
    revocations: list[Row] = []
    invalid: list[tuple[int, str]] = []
    regime_start: int | None = None
    for row in ordered:
        if row.role in ADMITTABLE:
            by_digest.setdefault(row.digest, row)
            if row.role == REVOCATION:
                revocations.append(row)
            continue
        if row.role != ADMISSION:
            continue
        role, target, by = (row.payload.get("admitted"), row.payload.get("record_sha256"),
                            row.payload.get("admitted_by"))
        if row.payload.get("record") != ADMISSION_RECORD or role not in ADMITTABLE \
                or not isinstance(target, str) or not isinstance(by, str) or not by:
            invalid.append((row.rank, ADMISSION_RECORD_MALFORMED))
            continue
        named = by_digest.get(target)
        if named is None or named.role != role or named.rank >= row.rank:
            invalid.append((row.rank, ADMISSION_TARGET_ABSENT))
            continue
        if target in admitted:
            invalid.append((row.rank, ADMISSION_TARGET_ALREADY_ADMITTED))
            continue
        if named.payload.get(PRINCIPAL_FIELD[role]) != by:
            invalid.append((row.rank, ADMISSION_PRINCIPAL_NOT_ADMITTER))
            continue
        if regime_start is None:
            if role != GRANT or named.payload.get("parent_grant_hash") != ROOT:
                invalid.append((row.rank, ADMISSION_BOOTSTRAP_NOT_ROOT_GRANT))
                continue
        else:
            revoked = _revoked(admitted_grants, {str(r.payload.get("grant_hash")) for r in revocations
                                                 if r.rank < row.rank})
            if not holds(by, POLICY_ADMIT, grants=admitted_grants, revoked=revoked, at=row.rank):
                invalid.append((row.rank, ADMISSION_NOT_HELD))
                continue
        admitted[target] = row.rank
        if role == GRANT:
            admitted_grants[target] = named.payload
        if regime_start is None:
            regime_start = row.rank
    return Admissions(regime_start, admitted, tuple(invalid))


def admission_payload(role: str, record_sha256: str, admitted_by: str) -> dict[str, Any]:
    """The admission record's payload: which record (by the SHA-256 of its canonical payload), in which role, admitted
    by whom."""
    return {"record": ADMISSION_RECORD, "admitted": role, "record_sha256": record_sha256, "admitted_by": admitted_by}


def predict(rows: Iterable[Row], *, role: str, record: Mapping[str, Any], record_digest: str,
            admitted_by: str, record_rank: int) -> str | None:
    """The code an admission of `record` (written at `record_rank`, its admission right after) would be judged invalid
    with, or None if it would be valid. What a door asks BEFORE it writes, so a refused admission writes nothing."""
    trial = list(rows) + [Row(record_rank, role, record, record_digest),
                          Row(record_rank + 1, ADMISSION, admission_payload(role, record_digest, admitted_by), "")]
    result = judge(trial)
    for rank, code in result.invalid:
        if rank == record_rank + 1:
            return code
    return None

"""Standing beliefs that name one object and say different things about it.

Belief revision is keyed on whole-statement word cover
(core.entities.relation): two statements about one file, address or account
that share few words are never set side by side, so a first guess about an
object stands unseen beside the record that shows it wrong. This module
groups the standing claims and conclusions by the objects they name and
hands each reader the pairs: the record reply (one row per older belief,
with its exits), the answer sheet (a pick's siblings) and the pre-report
synthesis (SAME OBJECT groups). Code finds "names the same object and says
something the other does not restate"; the model judges whether both hold.

Objects are lexical shapes, universal ones: core.entities.extract's
discriminative types without times, plus domain names (domains_in). A file
name is one object on one host (the incident map's rule,
core.incident_map.IncidentMap._key); a hash, an address, a URL, a domain, a
mail address and a DOMAIN\\user account are one object case-wide. A
host-less belief's file name meets host-less beliefs only.

ATLAS_SAME_OBJECT (default on); off leaves the reply, the sheet, the
synthesis message and its fingerprint as they were.
"""
from __future__ import annotations

import functools
import os
import re
from typing import Any, Iterable

_KINDS = ("claim", "conclusion")
# Rows quoted in one record reply, and siblings one answer sheet adds on top
# of its picks: a size bound per reply and per sheet, not a run cap.
BESIDE_SHOWN = 3
QUOTE_CHARS = 900      # core.answer_synthesis.COMPOSE_STATEMENT_CHARS
SYNTH_HEAD = ("SAME OBJECT (beliefs naming one object: a group is a contradiction only when two of its "
              "statements cannot both hold)")


def same_object_on() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_SAME_OBJECT", True)


@functools.lru_cache(maxsize=4096)
def objects(text: str) -> frozenset[str]:
    """The objects a statement names: discriminative entities without
    times, and domain names as ``domain:<name>``."""
    from core.entities import discriminative, domains_in, extract
    found = {e for e in discriminative(extract(text)) if not e.startswith("ts:")}
    return frozenset(found | {f"domain:{d}" for d in domains_in(text)})


def _threshold() -> float:
    from core.entities import near_duplicate_min
    return near_duplicate_min() or 0.7


def says_else(new: str, old: str, obj: str) -> list[str]:
    """``old``'s sentences naming ``obj`` that no sentence of ``new``
    restates, refines or elaborates (either direction); [] when new restates
    or refines old as a whole."""
    return list(_says_else(new, old, obj, _threshold()))


@functools.lru_cache(maxsize=8192)
def _says_else(new: str, old: str, obj: str, th: float) -> tuple[str, ...]:
    from core.entities import relation
    from tools._gates.universal_from_truncated import split_sentences

    def related(a: str, b: str) -> bool:
        return bool(relation(a, b, threshold=th, elaborates=True) or relation(b, a, threshold=th, elaborates=True))
    if related(new, old):
        return ()
    mine = split_sentences(new)
    return tuple(s for s in split_sentences(old) if obj in objects(s) and not any(related(m, s) for m in mine))


def _num(nid: str) -> int:
    digits = re.sub(r"\D", "", str(nid or ""))
    return int(digits) if digits else 0


def standing(nodes: dict) -> list[dict]:
    from core.claim_graph import is_current_belief
    return sorted((n for n in (nodes or {}).values() if isinstance(n, dict) and n.get("kind") in _KINDS
                   and n.get("id") and is_current_belief(n)), key=lambda n: _num(n["id"]))


def keys(node: dict) -> set[tuple[str, str]]:
    """(object, host) for each object a belief names: the host for a file
    name, "" for every other kind."""
    host = str(node.get("host") or "").strip().casefold()
    return {(o, host if o.startswith("file:") else "") for o in objects(str(node.get("statement") or ""))}


def _own(node: dict) -> set[str]:
    """Ids a belief is built from or revises: never its siblings."""
    out = {str(b) for b in node.get("basis_ids") or []}
    for f in ("promoted_from_claim_id", "refines", "supersedes"):
        if node.get(f):
            out.add(str(node[f]))
    return out


def _covered(nodes: dict) -> set[frozenset[str]]:
    """Pairs a conflict node of any status names: ruled or under review."""
    out: set[frozenset[str]] = set()
    for c in (nodes or {}).values():
        if isinstance(c, dict) and c.get("kind") == "conflict":
            ids = [str(i) for i in c.get("conflicting_claim_ids") or []]
            out |= {frozenset((a, b)) for i, a in enumerate(ids) for b in ids[i + 1:]}
    return out


def _skipped(a: dict, b: dict, covered: set[frozenset[str]]) -> bool:
    return (b["id"] in _own(a) or a["id"] in _own(b) or frozenset((a["id"], b["id"])) in covered
            or a.get("supersedes_declined") == b["id"] or b.get("supersedes_declined") == a["id"])


def beside(nodes: dict, node: dict, pool: list[dict] | None = None) -> list[dict]:
    """The standing beliefs that name an object ``node`` names and say
    something about it ``node`` does not restate: rows {object, id, node,
    sentences}, one per (belief, object), rarest object first, then oldest.
    Skipped: the node's own basis, refined or revised ids, a pair a
    conflict covers, a pair a declined supersedes= named."""
    pool = standing(nodes) if pool is None else pool
    mine = keys(node)
    if not mine:
        return []
    covered = _covered(nodes)
    df: dict[tuple[str, str], int] = {}
    for n in pool:
        for k in keys(n) & mine:
            df[k] = df.get(k, 0) + 1
    stmt = str(node.get("statement") or "")
    rows = []
    for n in pool:
        if n["id"] == node.get("id") or _skipped(node, n, covered):
            continue
        for k in keys(n) & mine:
            said = says_else(stmt, str(n.get("statement") or ""), k[0])
            if said:
                rows.append({"object": k, "id": n["id"], "node": n, "sentences": said})
    rows.sort(key=lambda r: (df.get(r["object"], 0), r["object"], _num(r["id"])))
    return rows


def _per_object_ends(rows: list[dict]) -> list[dict]:
    """Per object (rarest first) its oldest and newest row: the record rule."""
    by_obj: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        by_obj.setdefault(r["object"], []).append(r)
    out = []
    for group in by_obj.values():
        out += [group[0]] + ([group[-1]] if len(group) > 1 else [])
    return out


def _label(obj: tuple[str, str], node: dict | None = None) -> str:
    host = str((node or {}).get("host") or obj[1] or "")
    return obj[0] + (f" on {host}" if obj[1] and host else "")


def _exits(old: dict, new: dict) -> list[str]:
    from core.claim_graph import withdraw_exit
    from core.conclusion_door import door_on
    o, n = old["id"], new["id"]
    if old.get("kind") == "conclusion" and door_on():
        basis = ",".join(dict.fromkeys([*[str(b) for b in old.get("basis_ids") or []], n]))
        revise = (f'claim.promote_conclusion(supersedes="{o}", basis_ids="{basis}", '
                  'statement="<the corrected conclusion>")')
    else:
        revise = f'claim.supersede(old_id="{o}", new_id="{n}", reason="<what changed>")'
    return ["  - both hold: nothing to do",
            f"  - {n} corrects or sharpens it ({o}'s indicators and question links pass to {n}): {revise}",
            f"  - {n} shows it wrong: {withdraw_exit(o, n)}",
            f"  - {o} shows {n} wrong: {withdraw_exit(n, o)}",
            f'  - the evidence does not decide yet: claim.add_conflict(statement="<what they disagree on>", '
            f'claim_ids="{o},{n}")']


def _stamp_key(obj: tuple[str, str]) -> str:
    return obj[0] + (f"@{obj[1]}" if obj[1] else "")


def _map_form(kind: str, value: str) -> str:
    """A value in the incident map's entity key form
    (core.incident_map.IncidentMap._key): lower case; an account its bare
    name (account_key); a file its last component, the object's form."""
    from core.incident_map import account_key
    v = str(value or "").casefold()
    if kind == "account":
        return account_key(v.replace("/", "\\"))
    return v.replace("\\", "/").rsplit("/", 1)[-1] if kind == "file" else v


def _conflict_named(obj: str, values: Iterable[str]) -> bool:
    """Whether a label conflict of the same reply (the map's entity keys)
    names ``obj``."""
    kind, _, v = obj.partition(":")
    return any(_map_form(kind, v) == _map_form(kind, c) for c in values)


def _about(row: dict, obj: str) -> bool:
    """Whether a typed row names the object. Rows keep their value as
    written: an account row the extractor reads no account in (a bare name,
    a UPN) names an account object of the same map key form."""
    v = str(row.get("value") or "")
    found = objects(v)
    if obj in found:
        return True
    kind, _, ov = obj.partition(":")
    return (kind == "account" and str(row.get("type") or "").strip().lower() == "account"
            and not any(o.startswith("account:") for o in found)
            and _map_form("account", v) == _map_form("account", ov))


def _sides(node: dict, obj: str) -> set[str]:
    """The sides a belief's typed rows give the object (unknown takes none)."""
    return {str(r.get("side") or "").strip().lower() for r in node.get("indicators") or []
            if isinstance(r, dict) and str(r.get("side") or "").strip().lower() not in ("", "unknown")
            and _about(r, obj)}


def _sides_differ(a: dict, b: dict, obj: str) -> bool:
    sa, sb = _sides(a, obj), _sides(b, obj)
    return bool(sa and sb and sa != sb)


def record_note(case_dir: str | os.PathLike | None, claim_id: str,
                label_conflicts: Iterable[str] = ()) -> str:
    """The record reply's same-object rows for a just created belief, or "".

    One row per older standing belief that names an object this one names
    and says something about it this one does not restate: its sentences
    quoted, then the exits. A row (older, object) is quoted once, and again
    only beside a record of a higher tier than any it was shown beside (the
    stamp core.claim_graph.mark_beside_shown writes), or beside one whose
    typed rows give the object another side than the older's do (a typed
    contradiction is due whatever the stamp says, and shown first); at
    most BESIDE_SHOWN rows, per object the oldest and the newest; the rest
    are counted, never named (an id without its sentence invites a blind
    supersede) and not stamped, so they come up at a later record. An
    object a label conflict of the same reply names is left to the map's
    note."""
    if not case_dir or not claim_id or not same_object_on():
        return ""
    from core.claim_graph import _TIER_RANK, get_node, load_graph, mark_beside_shown
    from core.coverage_ledger import shown_name
    nodes = load_graph(case_dir).get("nodes") or {}
    node = get_node({"nodes": nodes}, claim_id)
    if not isinstance(node, dict) or node.get("kind") not in _KINDS:
        return ""
    rank = _TIER_RANK.get(str(node.get("confidence") or "").upper(), 0)
    conflicts = list(label_conflicts)
    def due(r: dict) -> bool:
        stamp = (r["node"].get("beside_shown") or {}).get(_stamp_key(r["object"]))
        return stamp is None or rank > int(stamp) or r["typed_else"]
    rows = [dict(r, typed_else=_sides_differ(r["node"], node, r["object"][0])) for r in beside(nodes, node)
            if not _conflict_named(r["object"][0], conflicts)]
    rows = sorted((r for r in rows if due(r)), key=lambda r: not r["typed_else"])
    if not rows:
        return ""
    chosen: list[dict] = []
    for r in (_per_object_ends([x for x in rows if x["typed_else"]])
              + _per_object_ends([x for x in rows if not x["typed_else"]])):
        if r["id"] not in {c["id"] for c in chosen}:
            chosen.append(r)
    shown, rest = chosen[:BESIDE_SHOWN], {r["id"] for r in rows} - {c["id"] for c in chosen[:BESIDE_SHOWN]}
    lines = [f"Standing beliefs name an object {claim_id} names and say something it does not restate; "
             "for each, take the exit that fits:"]
    stamps: dict[str, dict[str, int]] = {}
    # A belief in an open conflict is settled by that conflict: its own
    # exits would withdraw or revise one member and leave the conflict open
    # between beliefs that are gone.
    in_conflict: dict[str, tuple[str, list[str]]] = {}
    for c in nodes.values():
        if isinstance(c, dict) and c.get("kind") == "conflict" and c.get("status") == "conflict":
            ids = [str(i) for i in c.get("conflicting_claim_ids") or []]
            for i in ids:
                in_conflict.setdefault(i, (str(c.get("id") or ""), ids))
    told: set[str] = set()
    for r in shown:
        old = r["node"]
        objs = sorted({x["object"] for x in rows if x["id"] == r["id"]})
        said = []
        for x in rows:
            if x["id"] == r["id"]:
                said += [s for s in x["sentences"] if s not in said]
        lines.append(f"- {old['id']} [{old.get('confidence') or '?'}] {old.get('host') or '-'} names "
                     + ", ".join(_label(o, old) for o in objs) + ": "
                     + shown_name(" ".join(said), limit=QUOTE_CHARS))
        kid, members = in_conflict.get(old["id"], ("", []))
        if kid and kid in told:
            lines.append(f"  - it stands in open conflict {kid}: the exit above settles it")
        elif kid:
            told.add(kid)
            lines.append(f"  - it stands in open conflict {kid} ({', '.join(members)}): when {claim_id} decides it, "
                         f'claim.resolve_conflict(conflict_id="{kid}", winning_claim_id="<the one of '
                         f'{" or ".join(members)} it bears out>", reason="<what {claim_id} shows>") (the others are '
                         "withdrawn); else nothing to do")
        else:
            lines += _exits(old, node)
        stamps[old["id"]] = {_stamp_key(o): rank for o in objs}
    if rest:
        lines.append(f"+{len(rest)} more standing beliefs on these objects, shown at a later record")
    try:
        mark_beside_shown(case_dir, stamps)
    except Exception:  # noqa: BLE001 - the note stands without its stamp
        pass
    return "\n".join(lines)


def _majority(pool: list[dict]) -> set[tuple[str, str]]:
    """Objects more than half of the standing beliefs name, from two
    beliefs on (core.answer_synthesis.belief_weights' rule): the case's
    subject, in the answer to every question."""
    if len(pool) < 2:
        return set()
    df: dict[tuple[str, str], int] = {}
    for n in pool:
        for k in keys(n):
            df[k] = df.get(k, 0) + 1
    return {k for k, c in df.items() if c > len(pool) / 2}


def sheet_siblings(nodes: dict, picks: list[str]) -> list[str]:
    """Beliefs an answer sheet shows beside its picks: in pick order, each
    pick's rows by the record rule, not already on the sheet, until
    BESIDE_SHOWN. Never in a pick's place: they come on top of the picks.
    A majority object brings none."""
    pool = standing(nodes)
    major = _majority(pool)
    have = set(picks)
    out: list[str] = []
    for pid in picks:
        node = nodes.get(pid)
        if not isinstance(node, dict):
            continue
        for r in _per_object_ends([r for r in beside(nodes, node, pool) if r["object"] not in major]):
            if r["id"] not in have:
                have.add(r["id"])
                out.append(r["id"])
                if len(out) >= BESIDE_SHOWN:
                    return out
    return out


def groups(nodes: dict) -> list[tuple[tuple[str, str], list[dict]]]:
    """Objects two or more standing beliefs name where at least one pair
    says something the other does not restate, smallest group first."""
    # Pairwise within one object's beliefs, a pair skipped once
    # both are in the group (and says_else memoised); a large object group
    # whose beliefs all restate each other still costs its square. Cap by
    # object rarity if a large case shows it.
    pool = standing(nodes)
    covered = _covered(nodes)
    by_key: dict[tuple[str, str], list[dict]] = {}
    for n in pool:
        for k in keys(n):
            by_key.setdefault(k, []).append(n)
    out = []
    for k, members in by_key.items():
        keep: set[str] = set()
        for i, a in enumerate(members):
            for b in members[i + 1:]:
                if (a["id"] in keep and b["id"] in keep) or _skipped(a, b, covered):
                    continue
                sa, sb = str(a.get("statement") or ""), str(b.get("statement") or "")
                if says_else(sb, sa, k[0]) or says_else(sa, sb, k[0]):
                    keep |= {a["id"], b["id"]}
        if len(keep) >= 2:
            out.append((k, [m for m in members if m["id"] in keep]))
    out.sort(key=lambda g: (len(g[1]), g[0]))
    return out


def synthesis_block(nodes: dict, bound: int, *, statements: bool = True) -> str:
    """The SAME OBJECT block of the synthesis message, within ``bound``:
    one line per group, smallest first while it fits, the rest counted.
    ``statements``: the grouped beliefs once each under the groups (False
    when another block of the message already lists every belief)."""
    gs = groups(nodes)
    if not gs:
        return ""

    def ref(n: dict) -> str:
        return f"{n['id']} [{n.get('confidence') or '?'}] {n.get('host') or '-'}"
    head = SYNTH_HEAD + ":"
    lines, beliefs, seen = [head], [], set()
    used, left = len(head), 0
    for k, members in gs:
        line = _label(k, members[0]) + ": " + ", ".join(ref(m) for m in members)
        new = [m for m in members if m["id"] not in seen] if statements else []
        rows = [f"{ref(m)}: {' '.join(str(m.get('statement') or '').split())[:QUOTE_CHARS]}" for m in new]
        cost = len(line) + 1 + sum(len(r) + 1 for r in rows) + (len("BELIEFS IN THESE GROUPS:") + 1
                                                               if rows and not beliefs else 0)
        if used + cost + 60 > bound:
            left += 1
            continue
        lines.append(line)
        beliefs += rows
        seen |= {m["id"] for m in new}
        used += cost
    if len(lines) == 1:
        return ""
    if beliefs:
        lines += ["BELIEFS IN THESE GROUPS:"] + beliefs
    if left:
        lines.append(f"[+{left} groups not shown: the input bound]")
    return "\n".join(lines)

"""Gate: external-world facts must be tool-checked — model memory is not evidence.

Principle (case-independent)
---------------------------
The analyst LLM has *parametric* knowledge: associations baked into its weights
from pre-training (web text, docs, blogs). That is **not** a Atlas tool result
and **not** case evidence. It is often stale or wrong.

CONFIRMED / LIKELY findings may only assert external-world identity facts when
the rows of a cited call show a **verifying tool** was run (or the claim
is a literal quote of case evidence — handled by not matching these patterns).

External-world fact classes covered here (extend ``_RULES`` as new lookup
tools appear):

  - MAC/OUI → organization          → enrich.oui_lookup
  - IP → geo / ASN / reputation     → enrich.vt_lookup_ip | abuseipdb | whois
  - Domain → ownership / reputation → enrich.vt_lookup_domain | whois | otx
  - File hash → malware family      → enrich.vt_lookup_hash
  - Malware family / tool name      → the name itself must appear in cited
                                      evidence (a scanner, rule or lookup
                                      that printed it)
  - CVE identity as confirmed cause → CVE string must appear in cited evidence
                                      *or* an enrich/advisory lookup marker
  - Explicit "from training / model memory / common knowledge" admissions

A literal evidence string (e.g. a USB product name) supports quoting that
string — it does **not** satisfy a different class (e.g. MAC-OUI→vendor).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

from ._match import lineage_evidence_text, printed_name


@dataclass(frozen=True)
class _ExternalFactRule:
    """One class of unchecked external claim → required verification marker.

    With ``name_group`` the claim names the external fact itself (a malware
    family), and the check is that this very name occurs in the cited
    evidence - some tool printed it - rather than that a lookup of any kind
    ran.
    """
    id: str
    claim: re.Pattern[str]
    evidence_ok: re.Pattern[str]
    remediation: str
    name_group: int = 0
    # A rule whose evidence is a tool's verdict, not a marker: called with
    # the cited calls and the run start, it replaces ``evidence_ok``.
    verdict: Optional[Callable[[list, Optional[float]], bool]] = None


def _re(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


# ── Family-name grammar ──────────────────────────────────────────────────────

# Names of network protocols, transport and application layers, Windows
# management interfaces and runtimes a DFIR reader uses as adjectives
# ("an SMB beacon", "the PowerShell loader"): universal knowledge, not a
# list of families. They are plain words, never a name.
_PROTOCOL_WORDS = frozenset({
    "smb", "http", "https", "dns", "tcp", "udp", "rdp", "ssh", "ftp", "smtp", "imap", "ldap",
    "kerberos", "ntlm", "wmi", "winrm", "powershell", ".net", "net", "tls", "ssl", "socks",
    "icmp", "webdav", "vpn", "api",
})
_PROTO = r"(?i:\.NET|" + "|".join(sorted((w for w in _PROTOCOL_WORDS if w != ".net"), key=len,
                                          reverse=True)) + r")\b"
# A class noun before the name ("the implant is X", "Malware identified as
# X"), in any case; a countable noun singular or plural ("the implants are X").
_NOUN_FIRST = (r"malware|ransomware|"
               r"(?:implant|beacon|trojan|backdoor|loader|stealer|rootkit|rat|toolkit|framework)s?")
# A class noun after the name ("a X loader", "the X RAT"): lowercase, which
# keeps a product's title-case name ("Microsoft Malware Protection") out;
# RAT is the one class acronym written in capitals. Limit: a title-case
# class noun ("The X Loader dropped") binds nothing.
_CLASS_NOUN = r"(?:malware|ransomware|(?:implant|beacon|trojan|backdoor|loader|stealer|rootkit|rat|RAT)s?)\b"
# A name word: capitalised, with '&' (ATT&CK) and dotted segments inside, so
# a scanner's dotted name ("Win.Trojan.X-1") and a file name ("X.dll") stay
# one word and printed_name decides on the whole. Limit: a vendor name joined
# by ':' or '/' ("Trojan:Win32/X.A", "Gen:Variant.X") binds only its first
# segment, which any cited output printing that word grounds.
_NAME_WORD = r"[A-Z][\w&-]{2,}(?:\.[\w-]{2,})*"
# The detection a verb names before the name: "matches the YARA rule X" and
# "matches signature X" bind X, the rule name a scanner prints. A scanner's
# verdict verb ("detected as X", "flagged as X") binds like "identified as".
_HOP = r"(?:(?:[\w&.-]+\s+)?(?i:rules?|signatures?|detection|verdict)\s+)?"
_VERB = (r"(?:(?:was|is|were|are)\s+)?(?:(?:identified|classified|attributed|recogni[sz]ed|known|"
         r"named|confirmed|assessed|detected|flagged|reported|labell?ed|tagged)\s+(?:as|to\s+be|to)|"
         r"consistent\s+with|matches|is|was|are|were|named|called)\s+(?:the\s+|a\s+|an\s+)?" + _HOP)


def _family_claim(name: str, protocol_run: bool) -> re.Pattern[str]:
    """Both orders of a name bound to a class noun, each match a lookahead:
    finditer tries every position, so an opener that binds nothing ("The
    implant") does not consume the "implant is X" after it. With
    ``protocol_run`` a run of protocol words may stand between the name and
    the noun ("X SMB beacon" binds X). Limit: a verb that does not follow the
    class noun directly ("... and is X", "X was the implant") binds nothing."""
    after = rf"\s+(?:{_PROTO}\s+)*" if protocol_run else r"\s+"
    body = (rf"\b(?i:{_NOUN_FIRST})\b(?:\s+family)?\s+{_VERB}{name}"
            rf"|\b{name}{after}{_CLASS_NOUN}")
    return re.compile(rf"(?=(?:{body}))", re.DOTALL)


# ATLAS_EXTERNAL_LOOKUP_FIRST: a protocol word is never the name's second
# word. Switched off, it may be ("X SMB beacon" binds "X SMB").
_FAMILY_CLAIM_V2 = _family_claim(rf"({_NAME_WORD}(?:\s+(?!{_PROTO}){_NAME_WORD})?)", True)
_FAMILY_CLAIM_V1 = _family_claim(rf"({_NAME_WORD}(?:\s+{_NAME_WORD})?)", False)

def _file_verdict(cited: list[dict], run_start: Optional[float]) -> bool:
    """A cited call returned a verdict on a file: a yara match of a rule the
    analyst did not write (the match fields printed_name reads), or a
    VirusTotal hash result some engine calls malicious. A scan with no
    match, a look-up that found nothing (a 404) or that failed verified
    nothing: that the check ran is not its result. Limit: the verdict is
    not tied to the hash the finding states."""
    from core.indicators import _output_text
    from ._match import analyst_authored_rule, yara_matches
    for e in cited:
        if str(e.get("cmd") or "").startswith("<py>:yara_"):
            if not analyst_authored_rule(e, run_start) and yara_matches(e):
                return True
        elif "vt_lookup_hash" in str(e.get("mcp_tool") or e.get("cmd") or "") and e.get("success") is not False:
            text = _output_text(e, 4_000_000)
            if any(int(n) > 0 for n in re.findall(r"[\"']malicious[\"']\s*:\s*(\d+)", text)):
                return True
    return False


# ── Claim detectors + required evidence markers ──────────────────────────────

_RULES: tuple[_ExternalFactRule, ...] = (
    _ExternalFactRule(
        id="mac_oui_vendor",
        claim=_re(
            r"(?:"
            r"(?:OUI|organizationally\s+unique(?:\s+identifier)?|"
            r"MAC\s*(?:address\s*)?(?:prefix|vendor)|mac\s*vendor)"
            r".{0,100}?"
            r"(?:belongs\s+to|assigned\s+to|maps\s+to|is\s+(?:registered\s+to|a)|"
            r"→|->|vendor|manufacturer|organisation|organization)"
            r"|"
            r"(?:belongs\s+to|assigned\s+to|registered\s+to|manufactured\s+by|"
            r"vendor\s+is|manufacturer\s+is)"
            r".{0,80}?"
            r"(?:based\s+on|from|via|per|using)\s+(?:the\s+)?(?:MAC|OUI|prefix)"
            r"|"
            r"(?:based\s+on|from|via|per)\s+(?:the\s+)?(?:MAC|OUI|prefix|MAC\s*OUI)"
            r".{0,80}?"
            r"(?:belongs|vendor|manufacturer)"
            r"|"
            r"(?:prefix|OUI)\s+[0-9A-Fa-f][:\-.]?[0-9A-Fa-f]{2}"
            r"[:\-.]?[0-9A-Fa-f]{2}.{0,40}?(?:belongs\s+to|is\s+|→|->|maps\s+to)"
            r")"
        ),
        evidence_ok=_re(
            r"(?:oui_lookup|enrich\.oui_lookup|enrich_oui_lookup|"
            r"ieee\s+ma-l|ieee\s+oui|oui\.txt|prefix_dashed|"
            r"registry[\"']?\s*:\s*[\"']?IEEE)"
        ),
        remediation=(
            "Call enrich.oui_lookup(mac_or_oui=…) against local IEEE oui.txt, "
            "cite that call_id, or downgrade to SUSPECTED/HUNCH and label "
            "the vendor unverified. A USB product string does not ground a "
            "MAC-OUI vendor claim."
        ),
    ),
    _ExternalFactRule(
        id="ip_geo_asn_reputation",
        claim=_re(
            r"(?:"
            r"\b(?:IP|IPv4|IPv6|address)\b.{0,60}?"
            r"(?:located\s+in|geolocat\w*|geo\s*ip|ASN\b|as[_ ]?number|"
            r"autonomous\s+system|hosted\s+(?:by|in)|belongs\s+to\s+(?:AS|ISP)|"
            r"reputation\s+(?:score|is)|malicious\s+(?:IP|address))"
            r"|"
            r"(?:geolocat\w*|ASN\b|as[_ ]?owner|ISP\b).{0,40}?"
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
            r")"
        ),
        evidence_ok=_re(
            r"(?:vt_lookup_ip|enrich\.vt_lookup_ip|abuseipdb|whois|"
            r"as_owner|\"asn\"\s*:|country[\"']?\s*:|geoloc)"
        ),
        remediation=(
            "Cite enrich.vt_lookup_ip / enrich.abuseipdb_check / whois output "
            "for that IP, or downgrade to HUNCH/SUSPECTED."
        ),
    ),
    _ExternalFactRule(
        id="domain_ownership_reputation",
        claim=_re(
            r"(?:"
            r"\b(?:domain|hostname|FQDN)\b.{0,80}?"
            r"(?:registered\s+(?:to|by)|owned\s+by|whois|registrar|"
            r"malicious\s+domain|typosquat|phishing\s+domain|"
            r"reputation\s+(?:score|is))"
            r"|"
            r"(?:registered\s+(?:to|by)|owned\s+by|whois\s+shows).{0,60}?"
            r"\b(?:domain|hostname)\b"
            r")"
        ),
        evidence_ok=_re(
            r"(?:vt_lookup_domain|enrich\.vt_lookup_domain|whois|"
            r"otx_.*domain|registrar|passive_dns|\"domain\"\s*:)"
        ),
        remediation=(
            "Cite enrich.vt_lookup_domain / whois / OTX domain lookup output, "
            "or downgrade to HUNCH/SUSPECTED."
        ),
    ),
    _ExternalFactRule(
        id="hash_malware_family",
        claim=_re(
            r"(?:"
            r"\b(?:MD5|SHA-?1|SHA-?256|hash)\b.{0,100}?"
            r"(?:is\s+(?:known\s+)?(?:malware|ransomware|trojan|backdoor|"
            r"stealer|family|detected\s+as)|identified\s+as|classified\s+as|"
            r"matches\s+(?:family|malware))"
            r"|"
            r"(?:malware\s+family|known\s+(?:malware|ransomware|trojan)|"
            r"detected\s+as\s+\w+).{0,80}?"
            r"\b(?:MD5|SHA-?1|SHA-?256|hash|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b"
            r")"
        ),
        evidence_ok=_re(r"(?!x)x"),   # a verdict must occur; see _file_verdict
        verdict=_file_verdict,
        remediation=(
            "Cite enrich.vt_lookup_hash (or a yara.scan_file hit that names the "
            "family) before asserting malware identity at CONFIRMED/LIKELY."
        ),
    ),
    # A family or tool name bound to a malware-class noun: "the implant is
    # Cobalt Strike", "malware identified as Emotet", "a RedCurtain implant".
    # The name is the analyst's unless a scanner, a rule hit or a lookup in
    # the cited evidence printed it. Grammar only - no list of families.
    _ExternalFactRule(
        id="malware_family_attribution",
        claim=_FAMILY_CLAIM_V1,
        evidence_ok=_re(r"(?!x)x"),   # the name itself must occur; see check()
        remediation=(
            "Name the family only when a cited scanner, rule hit or lookup "
            "(yara.scan_file, misc.capa_analyze, misc.clamscan_file, "
            "enrich.vt_lookup_hash) printed that name, "
            "and cite that call - or downgrade to SUSPECTED and state the "
            "attribution as a hypothesis."
        ),
        name_group=1,
    ),
    _ExternalFactRule(
        id="cve_identity",
        claim=_re(
            r"(?:"
            r"\bCVE-\d{4}-\d{4,}\b.{0,80}?"
            r"(?:exploited|used\s+to|caused|is\s+the\s+(?:root\s+)?cause|"
            r"confirmed|responsible\s+for|vulnerability\s+was)"
            r"|"
            r"(?:exploited|root\s+cause|vulnerability\s+was|patched\s+via)"
            r".{0,60}?\bCVE-\d{4}-\d{4,}\b"
            r")"
        ),
        # Either the CVE ID appears in cited tool output, or an advisory lookup.
        evidence_ok=_re(
            r"(?:CVE-\d{4}-\d{4,}|nvd\.nist|cve\.mitre|advisory|"
            r"enrich\.|vuln)"
        ),
        remediation=(
            "The CVE ID must appear in cited tool/evidence output (advisory, "
            "patch note, scanner hit), or downgrade — do not assign a CVE from "
            "model memory alone."
        ),
    ),
)

def _lookup_first() -> bool:
    from core.envfile import env_flag
    return env_flag("ATLAS_EXTERNAL_LOOKUP_FIRST")


# Explicit admissions that the source is model memory / "common knowledge".
_PARAMETRIC_SOURCE_RE = _re(
    r"\b(?:from\s+(?:my\s+)?(?:training|prior)\s+knowledge"
    r"|from\s+model\s+memory"
    r"|based\s+on\s+(?:common|general|public|internal)\s+knowledge"
    r"|known\s+(?:manufacturer|vendor|family|CVE)\s+of"
    r"|without\s+(?:an?\s+)?(?:tool|lookup|registry|database)\s+check"
    r"|I\s+(?:know|recall)\s+(?:that|from)\b)"
)


def check(ctx) -> Optional[dict]:
    if ctx.tier not in {"CONFIRMED", "LIKELY"}:
        return None

    desc = ctx.description or ""
    # What the cited calls printed, and which tools they were: that a
    # verifying tool ran is the trace's record of the call, not the
    # analyst's words; its arguments are left out. A call recorded as failed
    # verified nothing: a look-up without its key is recorded with the
    # service's name in its error.
    evidence = f"{lineage_evidence_text(ctx, successful_only=True)} \n {_cited_tool_names(ctx)}"

    if _PARAMETRIC_SOURCE_RE.search(desc):
        return {
            "gate": "external_knowledge_grounding",
            "success": False,
            "error": (
                "[external_knowledge_grounding] This finding treats model "
                "training memory / 'common knowledge' as a factual source. "
                "Atlas only accepts (1) literal case-evidence strings or "
                "(2) cited verifying-tool output. Re-run the appropriate "
                "enrich.* / whois / scanner tool and cite it, or downgrade "
                "to HUNCH/SUSPECTED and label the claim unverified."
            ),
            "detail_gate": "parametric_source",
        }

    for rule in _RULES:
        named = ""
        if rule.name_group:
            # Every binding in the description is read: the sentence opener
            # "The implant" is grammar, the later "implant is X" is the claim.
            # The name must come from a tool: the analyst's own
            # supporting_evidence repeating it is the same claim twice.
            if _lookup_first():
                cited = _cited_entries(ctx)
                run_start = _run_start(ctx)
                names = [_claimed_name(m) for m in _FAMILY_CLAIM_V2.finditer(desc)]
                names = [n for n in dict.fromkeys(names)
                         if n and not any(printed_name(e, n, run_start) for e in cited)]
                if not names:
                    continue
                return _lookup_first_refusal(rule, names[0], desc, cited, ctx)
            printed = _cited_tool_text(ctx).lower()
            names = [_claimed_name(m) for m in rule.claim.finditer(desc)]
            names = [n for n in names if n and n.lower() not in printed]
            if not names:
                continue
            named = names[0]
        else:
            if not rule.claim.search(desc):
                continue
            if (rule.verdict(_cited_entries(ctx), _run_start(ctx)) if rule.verdict
                    else rule.evidence_ok.search(evidence)):
                continue
            if rule.id in _INTEL_RATEABLE and _intel_grounded(ctx, desc):
                continue
        return {
            "gate": "external_knowledge_grounding",
            "success": False,
            "error": _mark_unavailable(
                f"[external_knowledge_grounding:{rule.id}] CONFIRMED/LIKELY "
                f"external-world fact requires a verifying tool result in the rows of "
                f"a cited call (input_call_ids; text in supporting_evidence is not a row). "
                + (f"No cited output prints the name {named!r}. {_brief_sentence(ctx, named)[0]}"
                   if named else "")
                + rule.remediation
                + ("" if "SUSPECTED" in rule.remediation
                   else " Or record it at SUSPECTED, naming what would verify it.")
            ),
            "detail_gate": rule.id,
            **({"unverified_name": named} if named else {}),
        }

    return None


# Rules whose claim is a rating an operator's threat context may state:
# "per intel-0003" attributes it to the row's source (core.threat_context).
_INTEL_RATEABLE = frozenset({"ip_geo_asn_reputation", "domain_ownership_reputation",
                             "hash_malware_family"})


def _intel_grounded(ctx, desc: str) -> bool:
    """The finding cites an active threat-context row whose value it names,
    and a cited evidence call shows that value: the rating is the source's
    claim, the presence the evidence's."""
    try:
        from core.threat_context import grounds_rating
        from .negative_completeness import _case_dir
        return bool(grounds_rating(_case_dir(ctx), desc, _cited_tool_text(ctx),
                                   also=ctx.supporting_evidence or ""))
    except Exception:  # noqa: BLE001 - no record, no grounding
        return False


def _cited_tool_text(ctx) -> str:
    """What the cited forensic tools printed (command line, excerpt, spilled
    output), without the analyst's own words."""
    from .citation_support import call_output_text, evidence_calls
    by_id = getattr(ctx.idx, "by_call_id", {}) or {}
    cids = list(ctx.input_call_ids or [])
    if ctx.linked_call_id:
        cids.append(ctx.linked_call_id)
    cited = [by_id.get(c) for c in dict.fromkeys(cids) if by_id.get(c)]
    return " \n ".join(call_output_text(e) for e in evidence_calls(cited))


def _cited_tool_names(ctx) -> str:
    """The names of the tools the cited calls ran (a typed tool's name, else
    the program a command line starts with), without their arguments. A
    call recorded as failed is left out: a look-up that answered "not
    configured" ran no check."""
    by_id = getattr(ctx.idx, "by_call_id", {}) or {}
    names = []
    for c in list(ctx.input_call_ids or []) + [ctx.linked_call_id]:
        e = by_id.get(c) if c else None
        if not isinstance(e, dict) or e.get("success") is False:
            continue
        cmd = str(e.get("mcp_tool") or e.get("cmd") or "").strip()
        cmd = cmd[len("<py>:"):] if cmd.startswith("<py>:") else cmd
        words = [w for w in cmd.split() if w not in ("sudo", "timeout", "env")]
        if words:
            names.append(words[0].rsplit("/", 1)[-1])
    return " ".join(names)


def _cited_entries(ctx) -> list[dict]:
    """The cited tool calls, read by id over the whole trace: a cited
    lookup is what grounds a name, so lookups are not filtered out here."""
    by_id = getattr(ctx.idx, "by_call_id", {}) or {}
    cids = []
    for c in list(ctx.input_call_ids or []) + [ctx.linked_call_id]:
        try:
            if c:
                cids.append(int(c))
        except (TypeError, ValueError):
            continue
    return [e for e in (by_id.get(c) for c in dict.fromkeys(cids))
            if isinstance(e, dict) and e.get("type") == "tool_call"]


def _run_start(ctx) -> Optional[float]:
    """When the trace's first entry was written (epoch seconds): a rule file
    older than that was not written by this run's analyst."""
    try:
        from datetime import datetime
        entries = list(getattr(ctx.log, "_entries", None) or [])
        stamp = next((str(e.get("ts")) for e in entries if isinstance(e, dict) and e.get("ts")), "")
        return datetime.fromisoformat(stamp).timestamp() if stamp else None
    except (TypeError, ValueError):
        return None


_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_FILE_ARG_KEYS = ("file_path", "path", "target", "input_path")


def _file_to_scan(desc: str, cited: list[dict]) -> str:
    """The file a scanner should read: a file a cited call read, preferring
    the one whose name the finding states, else a path the finding names."""
    import os
    from ._match import _call_args
    files = []
    for e in cited:
        args = _call_args(e)
        files += [str(args[k]) for k in _FILE_ARG_KEYS if isinstance(args.get(k), str) and args.get(k)]
    low = desc.lower()
    for f in files:
        base = os.path.basename(f.replace("\\", "/")).lower()
        if base and base in low:
            return f
    from core.entities import _UNIX_PATH_RE, _WIN_PATH_RE
    m = _UNIX_PATH_RE.search(desc) or _WIN_PATH_RE.search(desc)
    if m:
        return m.group(0).rstrip(".,;:)")
    return files[0] if files else ""


# The scanners a family refusal names for a file, in the order it offers
# them; a hash goes to enrich.vt_lookup_hash.
_SCAN_TOOLS = ("yara.scan_file", "misc.capa_analyze", "misc.clamscan_file")
_VT_HASH = "enrich.vt_lookup_hash"


def _lookup_first_refusal(rule, name: str, desc: str, cited: list[dict], ctx=None) -> dict:
    """The refusal leads with the check to run, ready to call; the
    downgrade comes last. A check this run cannot call is named once with
    its mark and never offered; with none left the SUSPECTED route leads.
    What a second gate's refusal keeps of this one is its head, so the name,
    the brief's id, the marks and the route come before the long arguments."""
    target = _file_to_scan(desc, cited)
    hashes = _HASH_RE.findall(desc)
    gone = _unavailable((*_SCAN_TOOLS, _VT_HASH))
    scanners = [t for t in _SCAN_TOOLS if t not in gone]
    vt_ok = _VT_HASH not in gone
    checks, ready = [], None
    if target and scanners:
        if scanners[0] == "yara.scan_file":
            ready = {"tool": "yara.scan_file", "args": {"file_path": target}}
            rest = " or ".join(scanners[1:])
            checks.append(f"yara.scan_file(file_path={target!r}) with the installed rule set (leave "
                          "rules_path out)" + (f", or {rest} on it" if rest else ""))
        else:
            checks.append(f"{' or '.join(scanners)} on {target!r}")
    if hashes and vt_ok:
        ready = ready or {"tool": _VT_HASH, "args": {"file_hash": hashes[0]}}
        checks.append(f"{_VT_HASH}({hashes[0]!r})")
    if not checks:
        # No check fits the file or hash the finding states (or it states
        # neither): the other check still runs on what the model can fetch,
        # the file or the file's hash, with no ready call (its argument is
        # not known).
        if scanners:
            checks.append(" or ".join(scanners) + " on the file that carries it")
        if vt_ok:
            checks.append(f"{_VT_HASH} on " + (f"the SHA-256 of {target!r} (hash.hash_file prints it)" if target
                                             else "its hash"))
    # The checks the finding's file or hash calls for (both when it names
    # neither); of these, the ones this run cannot call are named once. With
    # no check left, every one of them is named.
    named = ((_SCAN_TOOLS if target or not hashes else ()) + ((_VT_HASH,) if hashes or not target else ())
             if checks else (*_SCAN_TOOLS, _VT_HASH))
    cannot = [t for t in named if t in gone]
    item_id = None
    try:
        from core.deferred_intents import work_order_on
        if work_order_on() and ready is not None:
            # The look-up survives the turn as a proposal for the director.
            from core.execution_log import log
            t = ({"path": ready["args"]["file_path"]} if "file_path" in ready["args"]
                 else {"source_hint": ready["args"].get("file_hash", "")})
            item_id = log.add_work_item("reason", [], ready["tool"], t, f"verify the name '{name}' the finding states",
                                        status="proposed")["call_id"]
    except Exception:  # noqa: BLE001 - the refusal stands without its item
        item_id = None
    brief, ac = _brief_sentence(ctx, name)
    route = ("record what the output shows without the name at the tier it supports, and the attribution "
             f"as a SUSPECTED hypothesis {f'citing {ac} in the text and ' if ac else ''}naming what would verify it.")
    if checks:
        body = ((f"Do not call {' or '.join(cannot)}. " if cannot else "")
                + f"Check it: {'; '.join(checks)}. Cite that call; the name is grounded by a match or a "
                f"result that prints it, not by a rule you write. Without a scanner result, {route}")
    else:
        body = (f"No check can run in this run{': ' + ', '.join(cannot) if cannot else ''}. "
                f"{route[:1].upper()}{route[1:]} A name is grounded only by a cited match or result that "
                "prints it, not by a rule you write.")
    return {
        "gate": "external_knowledge_grounding",
        "success": False,
        **({"work_item": item_id} if item_id else {}),
        "error": _mark_unavailable(
            f"[external_knowledge_grounding:{rule.id}] No cited output prints the name {name!r}. "
            f"{brief}{body}", gone),
        "detail_gate": rule.id,
        "unverified_name": name,
        **({"ready_call": ready} if ready else {}),
    }


def _brief_sentence(ctx, name: str) -> tuple[str, str]:
    """``(sentence, ac-id)`` when the analyst's prior knowledge names
    ``name`` (word-bounded, any case): the id of the active analyst-context
    entry whose text carries it, else a bullet of the brief's prior-knowledge
    section with no entry (no id). ``("", "")`` otherwise; the brief's
    questions and scope are never read. The statement stays the analyst's
    word: it is a hypothesis until a cited output prints the name
    (core.case_knowledge.CONTRACT)."""
    import os
    from .negative_completeness import _case_dir
    case = _case_dir(ctx) if ctx is not None else None
    if not name or not isinstance(case, (str, os.PathLike)):
        return "", ""
    word = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)", re.IGNORECASE)
    try:
        from core.analyst_context import list_context
        ac = next((str(e.get("id") or "") for e in list_context(case, active_only=True)
                   if word.search(str(e.get("text") or ""))), "")
        if not ac:
            from core.case_knowledge import section_text
            from core.investigation_tasks import read_case_markdown
            if not word.search(section_text(read_case_markdown(case))):
                return "", ""
    except Exception:  # noqa: BLE001 - no readable brief, no sentence
        return "", ""
    return (f"The brief names it{f' ({ac})' if ac else ''}: the analyst's word, not evidence, so at most "
            "a SUSPECTED hypothesis until a cited output prints it. "), ac


# A tool a refusal of this gate names, with its call expression when one
# follows (quoted arguments kept whole).
_TOOL_CALL_RE = re.compile(r"\b(?:enrich|yara|misc)\.\w+(?:\((?:[^()'\"]|'[^']*'|\"[^\"]*\")*\))?")


def _unavailable(tools) -> dict[str, str]:
    """``{tool: why}`` for each of ``tools`` this run cannot call: the
    availability mark's own words (tools.tool_capabilities.unavailable_tools,
    a missing key included), else a program or module the tool needs. {}
    when the marks cannot be read."""
    try:
        from tools.tool_capabilities import _not_installed, is_installed, unavailable_tools
        marks, missing = unavailable_tools(), _not_installed()
    except Exception:  # noqa: BLE001 - no marks, nothing marked
        return {}
    out = {}
    for t in dict.fromkeys(tools):
        why = marks.get(t) or ("" if is_installed(t, missing) else "not installed on this host")
        if why:
            out[t] = why
    return out


def _mark_unavailable(text: str, gone: Optional[dict[str, str]] = None) -> str:
    """``text`` with each tool it names that this run cannot call marked
    once, after its first call expression ("enrich.vt_lookup_hash('...')
    (unavailable in this run: no VIRUSTOTAL_API_KEY configured)"), so a
    refusal never sends the model to a call that fails."""
    if gone is None:
        gone = _unavailable(m.group(0).split("(", 1)[0] for m in _TOOL_CALL_RE.finditer(text))
    seen: set[str] = set()

    def mark(m: "re.Match[str]") -> str:
        tool = m.group(0).split("(", 1)[0]
        if tool not in gone or tool in seen:
            return m.group(0)
        seen.add(tool)
        return f"{m.group(0)} (unavailable in this run: {gone[tool]})"
    return _TOOL_CALL_RE.sub(mark, text) if gone else text


# A negation opening a binding ("is NOT X") denies the name it would bind,
# and so does one directly before it ("is not a X loader", "No X loader
# was found"). Limit: a negation further back ("found no sign of a X
# loader") does not reach the binding, and "not only a X loader" binds
# nothing.
_NEGATIONS = frozenset({"not", "no", "never"})
_NEGATED = re.compile(r"\b(?i:not|no|never|neither|nor|without)\s+(?:(?i:a|an|the|any)\s+)?$")
_ATTACK_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
_PARTICIPLE = re.compile(r"[A-Z][a-z]+ed")
_BARE_COPULA = re.compile(r"\b(?:is|was|were|are)\s+(?:the\s+|a\s+|an\s+)?$")
# Where a sentence opens: a word there is capitalised by grammar.
_SENTENCE_OPEN = re.compile(r"(?:^|[.;:!?]\s+|\n\s*)$")


def _claimed_name(m: "re.Match[str]") -> str:
    """The family or tool name a match binds to a malware-class noun, or ''
    when the capitalised words are sentence grammar rather than a name.
    A compound binds its head ("X-based", "X-derived" -> X; "UPX-packed" ->
    UPX, grounded once a cited output prints it); the ATT&CK id shape and
    the words of the shared vocabularies are plain. Limits: a hyphenated
    two-word head keeps its hyphen ("A-B-like" -> A-B, which an output
    printing "A B" does not ground); a one-word name ending in -ed after
    the class noun's verb ("is Shredded", "reported as Shredded"), after a
    bare copula ("is a Shredded loader") or opening a sentence ("Shredded
    loader ran") is read as a participle and binds nothing, while "found a
    Shredded loader" binds; a two-word name whose first word ends in -ed
    ("Scattered X") binds its second word, which an output printing the
    whole name grounds; any other capitalised word after the verb that no
    vocabulary holds ("is Persistent") binds, and a cited output printing
    it grounds it."""
    from .named_actor_attribution_grounding import _NAME_STOPS
    idx = next((i for i, g in enumerate(m.groups(), 1) if g), 0)
    words = m.group(idx).split() if idx else []
    before = m.string[:m.start(idx)] if idx else ""
    if not words or words[0].lower() in _NEGATIONS or _NEGATED.search(before):
        return ""
    # A participle opening the binding is the sentence's verb ("Recovered X
    # loader", "Observed beacon"), never the name.
    if _PARTICIPLE.fullmatch(words[0]) and (len(words) > 1 or _SENTENCE_OPEN.search(before)):
        words.pop(0)
        if not words:
            return ""
    # A lone participle after the class noun's verb (group 1, every _VERB
    # form) is a state or a scanner's action ("reported as Quarantined"),
    # as it is after a bare copula in the name-first order.
    if (len(words) == 1 and _PARTICIPLE.fullmatch(words[0])
            and (idx == 1 or _BARE_COPULA.search(before))):
        return ""
    words = [re.split(r"-(?=[a-z])", w, maxsplit=1)[0] for w in words]

    def plain(w: str) -> bool:
        return (w in _NAME_STOPS or w.lower() in _GENERIC_WORDS or w.lower() in _PROTOCOL_WORDS
                or _ATTACK_ID.fullmatch(w) is not None)
    # Switched off, a plain word after the name stays part of it ("X SMB").
    while _lookup_first() and words and plain(words[-1]):
        words.pop()
    while words and plain(words[0]):
        words.pop(0)
    return " ".join(words)


# Capitalised words that describe a malware-class noun without naming a
# family: what kind of thing it is, where it sat, what it did.
_GENERIC_WORDS = frozenset({
    "windows", "unknown", "custom", "generic", "suspected", "possible", "likely",
    "known", "new", "second", "additional", "further", "malicious", "memory",
    "resident", "injected", "packed", "encrypted", "commodity", "remote",
    "access", "http", "https", "tcp", "dns", "powershell", "python", "java",
    "the", "this", "that", "an", "another", "its", "their", "our",
    # Universal vocabularies (no family among them); a gap fails to a
    # refusal that names the word, never to a pass. Atlas's tiers, scanner
    # verdicts and severities:
    "confirmed", "unconfirmed", "hunch", "suspicious", "benign", "clean", "legitimate",
    "high", "medium", "low", "critical",
    # the ATT&CK framework's own name:
    "mitre", "att&ck",
    # encodings and ciphers:
    "base64", "hex", "xor", "aes", "rc4", "des", "utf-8", "utf-16", "unicode", "ascii", "gzip", "zlib",
    # file formats:
    "dll", "exe", "elf", "pe", "msi", "lnk", "iso", "zip", "jar", "apk", "macho",
    # platforms, runtimes and servers:
    "linux", "unix", "macos", "android", "rust", "golang", "nim", "iis", "apache", "nginx", "docker",
    # counts and quantifiers ("Two X loaders"):
    "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "several", "multiple",
    "many", "few", "some", "other",
    # states of a process, service, session or connection, as tools print
    # them (limit: a family written as one of these words alone binds nothing):
    "active", "inactive", "running", "idle", "listening", "online", "offline",
    # public scanners, rule formats and detection products:
    "yara", "sigma", "clamav", "capa", "defender", "virustotal", "suricata", "snort", "edr",
})

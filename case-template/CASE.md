# Case: <CASE_ID>

**Case ID:** <CASE_ID>

**Engagement:** incident-response
<!-- incident-response: a live incident; Atlas records first-hour precautions
     (preserve, isolate, block) as recommendations for the responder.
     examination: a device or image examined after the fact; the owner's
     duties remain (each step applies to systems still in service), and a
     mitigation from the ATT&CK table is recorded as a lesson. -->

**System owner:** victim
<!-- Whose system the evidence comes from; the first word decides.
     victim: the organisation or person whose systems were attacked or
     abused; remediation is recommended to them (an insider on a company
     PC is a suspect on a victim's system: write victim).
     suspect: the device of the person under investigation; no remediation
     is recommended to its owner, investigative next steps and legal
     process apply instead.
     unknown, or the line left out: no side is assumed. No remediation is
     addressed to an owner, a value gets a side only where a finding's own
     evidence shows it, and the report says the brief names no system owner. -->

## Investigation Requests

<!-- Append one bullet per request, for example:
- Determine whether the workstation was compromised.
- Identify the initial access vector.
- Search for persistence and staging.
-->

## What you already know

<!-- Optional. What the analyst brings to the case before any evidence is
     opened: a working theory, indicators seen elsewhere (an address from
     the firewall, a hash from an alert, an account name), a time window,
     and facts about the environment (the admin jump host, a service
     account, what normal activity looks like). One bullet per item works
     well; a pasted list or log excerpt can go in a code fence, closed by a
     line of three backticks of its own: an unclosed fence turns the rest of
     this file into code, its requests and evidence links included.
     For example:
- We suspect a ransomware intrusion that began around <date>.
- The firewall logged outbound connections from <host> to <ip>.
- The EDR alert carried the hash <sha256>.
- <ip> is our admin jump host.
     Atlas seeds searches from the indicators here, tests a theory as a
     lead, and reads a fact about the environment as context, never as an
     allowlist. Nothing in this section becomes a finding by itself, and a
     miss is never taken as proof of absence. The owner's network ranges
     and domains go in the Environment table below, single machines in a
     Systems table (see there). -->

## Environment

The ranges and domains below are the system owner's, every address inside a range and every name under a domain included. An attacker can act from inside them: a listed value is never benign by that alone.

<!-- Optional. One row per value; Kind is one of:
     range         a network the owner runs, as a CIDR (10.0.0.0/24) or one
                   address; a range broader than /8 (IPv6 /32), or one across
                   the edge of a private block, is not read
     domain        the owner's directory or DNS domain; a dotted domain
                   covers every name under it
     organisation  the owner's name, context for the model only
     site          a location of the owner's, context for the model only
     What a listed value (a range, a domain, a Systems row) does, by the
     System owner line above. An address in a listed range, a name under
     a listed domain or a listed host that a finding states as the
     attacker's is reported as
       victim: the victim's, marked compromised (used by the attacker);
       suspect: the subject's, marked compromised (used by the attacker);
       unknown: on no side (the attacker side is not taken).
     One typed with no side is the victim's or the subject's; one stated
     as the victim's or a third party's stays as stated. Under victim, one
     of the victim's that a finding states as the source of the attacker's
     activity is marked compromised as well. A listed value is never a
     block item.
     Example rows (copy one below the header and fill it in):
| range | 10.0.0.0/24 | office network |
| domain | corp.example.com | directory and DNS |
| organisation | Example Corp | |
| site | head office | |
     Single machines go in their own table under a heading of its own,
     "## Systems", after this section:
| Host | IP | Serial | Role |
| CORP-WS01 | 10.0.0.7 | | workstation |
     Its IP and Serial columns bind the address and the serial to the host
     (a Domain column binds the owner's domain). -->

| Kind | Value | Notes |
|------|-------|-------|

## Evidence Links

<!-- Optional but recommended: bind host names to evidence paths.
     Atlas reads this into .atlas/evidence_links.json for focus seeds.
     Kind: disk | memory | pcap | tabular | evtx | alias | principal | other -->

<!-- Example rows (copy one below the header and fill it in):
| <HOST> | disk | evidence/<HOST>/<image>.vmdk | <descriptor or E01> |
| <EDR_NAME> | alias | <HOST> | EDR device name for the same host |
| <account> | principal | | compromised account |
-->

| Label | Kind | Path | Notes |
|-------|------|------|-------|

<!--
CASE.md is the investigator work inbox — not findings, not memory, not a report.

Atlas owns investigation state under .atlas/:
  - investigation_tasks.json  (task lifecycle)
  - investigation_plan.json   (pre-execution checklist)
  - evidence_links.json       (host/path map from Evidence Links above)
  - claim_graph.json          (beliefs)
  - evidence_catalog.json     (evidence fingerprints)

Evidence: place files under ./evidence/ — Atlas discovers them automatically.
Outputs: ./analysis/, ./exports/, ./reports/ (fixed conventions).

Do not paste findings or report content here. Append investigation requests
and keep Evidence Links as a short host↔path map only.
-->

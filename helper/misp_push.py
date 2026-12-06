"""
MISP integration for Kanvas: push the case in a SOD workbook to a MISP instance as one event.

What is sent
  - Indicators sheet -> MISP attributes (to_ids) or objects: IPAddress -> ip-dst, DomainName -> domain,
    URL -> url, EmailAddress -> email, UserAgent -> user-agent, Mutex -> mutex, RegistryPath -> regkey,
    JA3-JA3S -> ja3-fingerprint-md5, FilePath -> filename, FileName (+ SHA256/SHA1/MD5 columns) -> file
    object, UserName -> user-account object, GPO / Other-Strings -> text. Notes and Source become the
    comment; a row TLP that differs from the case TLP becomes an attribute tag. Defanged values
    ("1.2.3[.]4", "hxxp://", "user[at]domain") are re-fanged first.
  - Case Info -> event title (CaseName), TLP tag, threat level (IncidentSeverity).
  - Timeline "MITRE Techniques" (e.g. "T1046 - Network Service Discovery") -> MITRE ATT&CK galaxy clusters,
    resolved on the server by technique ID, so ATT&CK name changes do not matter.
  - Timeline, Systems, Accounts and Recommendations -> a Markdown event report.

UUIDs are derived from the case (CaseID, else the file name) and from each value, so pushing the same
case again updates the existing event instead of creating a duplicate. The default distribution is
0 (your organisation only): sharing further is an explicit choice (--distribution).

Command line (from the Kanvas folder):
    python -m helper.misp_push case.xlsx --dry-run                 # show what would be sent
    python -m helper.misp_push case.xlsx --url https://misp.example --key-file ~/.misp.key [--publish]

The API key is never taken from the command line: --key-file, else $KANVAS_MISP_KEY_FILE, else
MISP_API_KEY in helper/api.yaml. The URL: --url, else $KANVAS_MISP_URL, else MISP_URL in helper/api.yaml.
Added to Kanvas 0.4.7 by Tudor Marian, 2026 (TISC course project); GNU GPL v3, like Kanvas.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import logging
import os
import pathlib
import re
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any

import openpyxl
import yaml

logger = logging.getLogger(__name__)

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/WithSecureOpenSource/Kanvas/misp-push")
API_YAML_PATH = pathlib.Path(__file__).resolve().parent / "api.yaml"

SHEET_CASE_INFO = "Case Info"
SHEET_INDICATORS = "Indicators"
SHEET_TIMELINE = "Timeline"
SHEET_SYSTEMS = "Systems"
SHEET_ACCOUNTS = "Accounts"
SHEET_RECOMMENDATIONS = "Recommendations"

# Kanvas IndicatorType -> (MISP category, MISP type)
ATTRIBUTE_TYPES = {
    "IPAddress": ("Network activity", "ip-dst"),
    "DomainName": ("Network activity", "domain"),
    "URL": ("Network activity", "url"),
    "EmailAddress": ("Payload delivery", "email"),
    "UserAgent": ("Network activity", "user-agent"),
    "Mutex": ("Artifacts dropped", "mutex"),
    "RegistryPath": ("Persistence mechanism", "regkey"),
    "JA3-JA3S": ("Network activity", "ja3-fingerprint-md5"),
    "FilePath": ("Artifacts dropped", "filename"),
    "FileName": ("Artifacts dropped", "filename"),
    "GPO": ("Other", "text"),
    "Other-Strings": ("Other", "text"),
}
HASH_COLUMNS = (("SHA256", "sha256", 64), ("SHA1", "sha1", 40), ("MD5", "md5", 32))
SEVERITY_TO_THREAT_LEVEL = {"critical": 1, "high": 1, "medium": 2, "low": 3}
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
HEX = re.compile(r"^[0-9a-fA-F]+$")


# ── workbook reading ────────────────────────────────────────────────────────────────
def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dt.datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, dt.date):
        return value.isoformat()
    return str(value).strip()


def read_sheet(workbook, name: str) -> list[dict[str, Any]]:
    """Rows of a sheet as dicts keyed by the (stripped) header; empty rows are skipped."""
    if name not in workbook.sheetnames:
        return []
    rows = workbook[name].iter_rows(values_only=True)
    try:
        headers = [_text(h) for h in next(rows)]
    except StopIteration:
        return []
    out = []
    for row in rows:
        record = {h: v for h, v in zip(headers, row) if h}
        if any(_text(v) for v in record.values()):
            out.append(record)
    return out


def read_case_info(workbook) -> dict[str, str]:
    """'Case Info' meta/meta-value pairs, keys without the trailing colon ('CaseName')."""
    info = {}
    for row in read_sheet(workbook, SHEET_CASE_INFO):
        key = _text(row.get("meta")).rstrip(":").strip()
        if key:
            info[key] = _text(row.get("meta-value"))
    return info


def refang(value: str) -> str:
    """Undo Kanvas' defang_text(): 1.2.3[.]4, hxxp(s)://, user[at]domain."""
    value = value.replace("[.]", ".").replace("[at]", "@")
    return re.sub(r"\bhxxp(s?)://", lambda m: "https://" if m.group(1) else "http://", value, flags=re.IGNORECASE)


def tlp_tag(value: str) -> str | None:
    """'TLP-Green' / 'TLP:GREEN' / 'green' -> 'tlp:green' (None if not a TLP level)."""
    level = re.sub(r"^\s*tlp\s*[-:_ ]?\s*", "", (value or "").strip(), flags=re.IGNORECASE).lower()
    level = {"white": "clear"}.get(level, level)
    return f"tlp:{level}" if level in ("red", "amber", "amber+strict", "green", "clear") else None


def technique_ids(text: str) -> list[str]:
    return TECHNIQUE_RE.findall(text or "")


def _md(value: Any) -> str:
    return _text(value).replace("|", "\\|").replace("\n", " ")


# ── conversion ──────────────────────────────────────────────────────────────────────
@dataclass
class CaseEvent:
    """Everything that will be sent, independent of any MISP server (used by --dry-run and the GUI)."""
    uuid: str
    info: str
    date: str
    threat_level_id: int
    tlp: str | None
    attributes: list[dict] = field(default_factory=list)
    objects: list[dict] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    report: str = ""
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (f"'{self.info}' ({self.uuid}): {len(self.attributes)} attributes, {len(self.objects)} objects, "
                f"{len(self.techniques)} ATT&CK techniques, TLP {self.tlp or 'none'}"
                + (f", {len(self.warnings)} warning(s)" if self.warnings else ""))


def _uid(event_uuid: str, *parts: object) -> str:
    return str(uuid.uuid5(uuid.UUID(event_uuid), "/".join(str(p) for p in parts)))


def _indicator(row: dict, case_tlp: str | None, ev: CaseEvent, row_no: int) -> None:
    kind = _text(row.get("IndicatorType"))
    value = refang(_text(row.get("Indicator")))
    hashes = {}
    for column, relation, length in HASH_COLUMNS:
        h = _text(row.get(column)).lower()
        if h:
            if len(h) == length and HEX.match(h):
                hashes[relation] = h
            else:
                ev.warnings.append(f"Indicators row {row_no}: {column} '{h}' is not a valid hash – ignored")
    if not value and not hashes:
        return
    if not kind:
        # same auto-detection as Kanvas' STIX export; imported here because helper.stix needs pandas,
        # which the CLI does not need for workbooks whose rows all have an IndicatorType
        from helper.stix import detect_indicator_type
        kind = detect_indicator_type(value) if value else "FileName"
        if kind in ("SHA256", "SHA1", "MD5"):  # a bare hash in the Indicator column
            hashes.setdefault(kind.lower(), value.lower())
            kind, value = "FileName", ""

    notes, source = _text(row.get("Notes")), _text(row.get("Source"))
    comment = "; ".join(x for x in (notes, f"Source: {source}" if source else "") if x)[:1000]
    row_tlp = tlp_tag(_text(row.get("TLP")))
    tags = [row_tlp] if row_tlp and row_tlp != case_tlp else []

    if (kind == "FileName" and hashes) or kind == "UserName":
        if kind == "UserName":
            name, rels = "user-account", {"username": value}
        else:
            name, rels = "file", ({"filename": value} if value else {}) | hashes
        obj_uuid = _uid(ev.uuid, "obj", name, json.dumps(rels, sort_keys=True))
        ev.objects.append({"name": name, "uuid": obj_uuid, "comment": comment, "tags": tags,
                           "attributes": [{"relation": r, "value": v, "uuid": _uid(obj_uuid, r)} for r, v in rels.items()]})
        return
    if kind not in ATTRIBUTE_TYPES:
        ev.warnings.append(f"Indicators row {row_no}: unknown IndicatorType '{kind}' – sent as text")
        kind = "Other-Strings"
    category, misp_type = ATTRIBUTE_TYPES[kind]
    if misp_type == "ip-dst":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            ev.warnings.append(f"Indicators row {row_no}: '{value}' is not an IP address – sent as text")
            category, misp_type = ATTRIBUTE_TYPES["Other-Strings"]
    ev.attributes.append({"category": category, "type": misp_type, "value": value, "to_ids": misp_type != "text",
                          "comment": comment, "tags": tags, "uuid": _uid(ev.uuid, "attr", misp_type, value)})


def _report(info: dict, timeline: list, systems: list, accounts: list, recommendations: list) -> str:
    out = [f"# {info.get('CaseName') or 'Kanvas case'}", ""]
    for key in ("CaseID", "TLP", "IncidentSeverity", "Labels", "CollectionDescription"):
        if info.get(key):
            out.append(f"- **{key}:** {info[key]}")
    sections = (
        ("Timeline (UTC)", timeline, ["Timestamp_UTC_0", "Event System", "<->", "Remote System", "Suspect Account",
                                      "MITRE Tactic", "MITRE Techniques", "Activity", "EvidenceType"]),
        ("Systems", systems, ["HostName", "IPAddress", "SystemType", "OS", "EntryPoint", "Reason for Listing"]),
        ("Accounts", accounts, ["UserName", "AccountType", "AccountPrivileges", "First known compromised use",
                                "Last known compromised use", "Notes"]),
        ("Recommendations", recommendations, ["Finding/Issue", "Recommendations", "ApplyTo", "Priority", "Status"]),
    )
    for title, rows, columns in sections:
        if not rows:
            continue
        out += ["", f"## {title}", "", "| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
        rows = sorted(rows, key=lambda r: _text(r.get("Timestamp_UTC_0"))) if title.startswith("Timeline") else rows
        out += ["| " + " | ".join(_md(r.get(c)) for c in columns) + " |" for r in rows]
    out += ["", "_Pushed from Kanvas (helper/misp_push.py)._"]
    return "\n".join(out)


def build_case_event(workbook_path: str | os.PathLike) -> CaseEvent:
    """Read a SOD workbook and convert it to a CaseEvent (no network access)."""
    path = pathlib.Path(workbook_path)
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        info = read_case_info(wb)
        timeline = read_sheet(wb, SHEET_TIMELINE)
        seed = info.get("CaseID") or path.stem
        stamps = sorted(r["Timestamp_UTC_0"] for r in timeline if isinstance(r.get("Timestamp_UTC_0"), dt.datetime))
        ev = CaseEvent(
            uuid=str(uuid.uuid5(NAMESPACE, f"case/{seed}")),
            info=info.get("CaseName") or f"Kanvas case {path.stem}",
            date=(stamps[0].date() if stamps else dt.date.today()).isoformat(),
            threat_level_id=SEVERITY_TO_THREAT_LEVEL.get(info.get("IncidentSeverity", "").lower(), 4),
            tlp=tlp_tag(info.get("TLP", "")),
        )
        for n, row in enumerate(read_sheet(wb, SHEET_INDICATORS), start=2):
            _indicator(row, ev.tlp, ev, n)
        seen = []
        for row in timeline:
            for tid in technique_ids(_text(row.get("MITRE Techniques"))):
                if tid not in seen:
                    seen.append(tid)
        ev.techniques = seen
        ev.report = _report(info, timeline, read_sheet(wb, SHEET_SYSTEMS), read_sheet(wb, SHEET_ACCOUNTS),
                            read_sheet(wb, SHEET_RECOMMENDATIONS))
    finally:
        wb.close()
    # the same value listed twice (e.g. once per source) would make MISP reject the duplicate UUID
    ev.attributes = list({a["uuid"]: a for a in reversed(ev.attributes)}.values())[::-1]
    ev.objects = list({o["uuid"]: o for o in reversed(ev.objects)}.values())[::-1]
    return ev


# ── MISP ────────────────────────────────────────────────────────────────────────────
@dataclass
class PushResult:
    event_id: str
    event_uuid: str
    action: str
    attributes: int
    objects: int
    galaxies: list[str]
    unresolved_techniques: list[str]
    published: bool


def _misp_event(case: CaseEvent, distribution: int, analysis: int, extends: str | None):
    from pymisp import MISPAttribute, MISPEvent, MISPObject

    e = MISPEvent()
    e.uuid, e.info, e.date = case.uuid, case.info, case.date
    e.distribution, e.threat_level_id, e.analysis = distribution, case.threat_level_id, analysis
    if extends:
        e.extends_uuid = extends
    if case.tlp:
        e.add_tag(case.tlp)
    for a in case.attributes:
        attr = MISPAttribute()
        attr.from_dict(**{k: a[k] for k in ("category", "type", "value", "to_ids", "comment", "uuid")}, distribution=5)
        for t in a["tags"]:
            attr.add_tag(t)
        e.add_attribute(**attr.to_dict())
    for o in case.objects:
        obj = MISPObject(o["name"], standalone=False)
        obj.uuid, obj.comment, obj.distribution = o["uuid"], o["comment"], 5
        for a in o["attributes"]:
            added = obj.add_attribute(a["relation"], value=a["value"], uuid=a["uuid"], distribution=5)
            for t in o["tags"]:
                added.add_tag(t)
        e.add_object(obj)
    return e


def _resolve_techniques(misp, ids: list[str]) -> tuple[dict[str, dict], list[str]]:
    """ATT&CK technique IDs -> galaxy clusters on this server (matched on '... - T1046')."""
    galaxies = {g["Galaxy"]["type"]: g["Galaxy"]["id"] for g in misp.galaxies(pythonify=False)}
    gid = galaxies.get("mitre-attack-pattern")
    found, missing = {}, []
    for tid in ids:
        hits = misp.search_galaxy_clusters(gid, context="all", searchall=tid, pythonify=False) if gid else []
        clusters = [c.get("GalaxyCluster", c) for c in hits or []]
        match = next((c for c in clusters if (c.get("tag_name") or "").endswith(f' - {tid}"')), None)
        if match:
            found[tid] = match
        else:
            missing.append(tid)
    return found, missing


def push_case(case: CaseEvent, url: str, key: str, verify_tls: bool = True, distribution: int = 0,
              analysis: int = 1, extends: str | None = None, update: bool = True, publish: bool = False) -> PushResult:
    """Create or update the case event on MISP; attach ATT&CK clusters and the report; optionally publish."""
    import urllib3
    from pymisp import MISPEvent, MISPEventReport, PyMISP

    if not verify_tls:
        urllib3.disable_warnings()
    misp = PyMISP(url, key, ssl=verify_tls, timeout=60)
    if extends and not misp.event_exists(extends):
        raise ValueError(f"extends: event {extends} is not on {url}")
    event = _misp_event(case, distribution, analysis, extends)
    if misp.event_exists(case.uuid):
        if not update:
            got = misp.get_event(case.uuid, pythonify=True)
            return PushResult(str(got.id), case.uuid, "unchanged", len(got.attributes), len(got.objects), [], [], bool(got.published))
        res, action = misp.update_event(event, pythonify=True), "updated"
    else:
        res, action = misp.add_event(event, pythonify=True), "created"
    if not isinstance(res, MISPEvent):
        raise RuntimeError(f"MISP rejected the event: {res}")

    clusters, missing = _resolve_techniques(misp, case.techniques)
    for tid, cluster in clusters.items():
        r = misp.attach_galaxy_cluster(res, cluster["id"])
        if isinstance(r, dict) and r.get("errors"):
            logger.warning("galaxy %s: %s", tid, r["errors"])

    report = MISPEventReport()
    report.uuid = _uid(case.uuid, "report")
    report.name, report.content, report.distribution = "Kanvas case report", case.report, 5
    existing = {r.uuid for r in misp.get_event_reports(res.id, pythonify=True) or []}
    if report.uuid in existing:
        misp.update_event_report(report, report.uuid)
    else:
        misp.add_event_report(res.id, report)

    if publish:
        misp.publish(res.uuid, alert=False)
    final = misp.get_event(res.uuid, pythonify=True)
    return PushResult(str(final.id), final.uuid, action, len(final.attributes), len(final.objects),
                      [c["tag_name"] for c in clusters.values()], missing, bool(final.published))


# ── settings ────────────────────────────────────────────────────────────────────────
def _api_yaml_value(name: str) -> str | None:
    try:
        data = yaml.safe_load(API_YAML_PATH.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    value = (data.get("api_keys") or {}).get(name)
    return str(value).strip() if value and str(value).strip() else None


def verify_tls_setting() -> bool:
    """MISP_VERIFY_TLS in helper/api.yaml ('no'/'false'/'0' turns verification off; default on)."""
    return (_api_yaml_value("MISP_VERIFY_TLS") or "yes").lower() not in ("no", "false", "0", "off")


def resolve_settings(url: str | None = None, key_file: str | None = None) -> tuple[str | None, str | None]:
    """(url, key) from arguments, environment or helper/api.yaml. The key is never logged."""
    url = url or os.environ.get("KANVAS_MISP_URL") or _api_yaml_value("MISP_URL")
    key_file = key_file or os.environ.get("KANVAS_MISP_KEY_FILE")
    if key_file:
        p = pathlib.Path(key_file).expanduser()
        if p.stat().st_mode & 0o077:
            raise PermissionError(f"{p} is readable by group/others – run: chmod 600 {p}")
        key = p.read_text(encoding="utf-8").strip()
    else:
        key = _api_yaml_value("MISP_API_KEY")
    return url, key


# ── command line ────────────────────────────────────────────────────────────────────
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m helper.misp_push", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("workbook", help="SOD workbook (.xlsx)")
    p.add_argument("--dry-run", action="store_true", help="only show what would be sent (no network)")
    p.add_argument("--json", action="store_true", help="with --dry-run: print the full event as JSON")
    p.add_argument("--url", help="MISP base URL (default: $KANVAS_MISP_URL or MISP_URL in helper/api.yaml)")
    p.add_argument("--key-file", help="file with the MISP API key, chmod 600 (default: $KANVAS_MISP_KEY_FILE "
                                      "or MISP_API_KEY in helper/api.yaml)")
    p.add_argument("--insecure", action="store_true",
                   help="do not verify the TLS certificate (self-signed lab MISP; or MISP_VERIFY_TLS: no in api.yaml)")
    p.add_argument("--distribution", type=int, choices=range(4), default=0,
                   help="0 your org only (default) | 1 this community | 2 connected communities | 3 all")
    p.add_argument("--analysis", type=int, choices=range(3), default=1, help="0 initial | 1 ongoing (default) | 2 completed")
    p.add_argument("--extends", help="UUID of an existing event this case extends")
    p.add_argument("--no-update", action="store_true", help="leave an existing event unchanged")
    p.add_argument("--publish", action="store_true", help="publish after pushing")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")

    case = build_case_event(a.workbook)
    print(case.summary())
    for w in case.warnings:
        print(f"  warning: {w}")
    if a.dry_run:
        print(f"  techniques: {', '.join(case.techniques) or '-'}")
        for x in case.attributes:
            print(f"  attribute {x['type']:<20} {x['value'][:90]}")
        for o in case.objects:
            print(f"  object    {o['name']:<20} " + ", ".join(f"{r['relation']}={r['value'][:16]}" for r in o["attributes"]))
        if a.json:
            print(_misp_event(case, a.distribution, a.analysis, a.extends).to_json(indent=2))
        return 0

    url, key = resolve_settings(a.url, a.key_file)
    if not url or not key:
        print("error: MISP URL and API key are required (see --help)", file=sys.stderr)
        return 2
    r = push_case(case, url, key, verify_tls=not a.insecure and verify_tls_setting(),
                  distribution=a.distribution, analysis=a.analysis,
                  extends=a.extends, update=not a.no_update, publish=a.publish)
    print(f"{r.action} event {r.event_id} ({r.event_uuid}) on {url}: {r.attributes} attributes, {r.objects} objects, "
          f"{len(r.galaxies)} ATT&CK clusters, published={r.published}")
    if r.unresolved_techniques:
        print(f"  not found in this MISP's ATT&CK galaxy: {', '.join(r.unresolved_techniques)} "
              "(update the galaxies on the server, then push again)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

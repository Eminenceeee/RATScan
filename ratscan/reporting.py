"""JSON and HTML report generation with RATScan branding."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ratscan import __version__
from ratscan.models import REPORT_SCHEMA_VERSION, SCANNER_NAME

VERDICT_KEYS = ("CLEAN", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE", "ERROR")
SEVERITY_KEYS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_VERDICT_RANK = {
    name: index
    for index, name in enumerate(("CLEAN", "INCONCLUSIVE", "ERROR", "SUSPICIOUS", "MALICIOUS"))
}


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_bytes(size: Any) -> str:
    try:
        value = float(size)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"


def summarize_results(results: list[dict[str, Any]]) -> dict[str, Any]:
    verdicts = [str(item.get("verdict", "INCONCLUSIVE")).upper() for item in results]
    counts = {key.lower(): 0 for key in VERDICT_KEYS}
    for verdict in verdicts:
        key = verdict.lower()
        counts[key] = counts.get(key, 0) + 1
    severity = {key: 0 for key in SEVERITY_KEYS}
    total_findings = 0
    max_risk = 0
    total_duration = 0
    for item in results:
        breakdown = item.get("severity_breakdown") or {}
        for key in SEVERITY_KEYS:
            severity[key] += int(breakdown.get(key, 0) or 0)
        total_findings += len(item.get("findings") or [])
        try:
            max_risk = max(max_risk, int(item.get("risk_score", 0) or 0))
            total_duration += int(item.get("duration_ms", 0) or 0)
        except (TypeError, ValueError):
            pass
    if verdicts:
        overall = max(verdicts, key=lambda name: _VERDICT_RANK.get(name, 0))
    else:
        overall = "INCONCLUSIVE"
    return {
        "files": len(results),
        "clean": counts["clean"],
        "suspicious": counts["suspicious"],
        "malicious": counts["malicious"],
        "inconclusive": counts["inconclusive"],
        "error": counts["error"],
        "overall_verdict": overall,
        "total_findings": total_findings,
        "max_risk_score": max_risk,
        "total_duration_ms": total_duration,
        "severity_breakdown": severity,
    }


def build_report(
    results: list[dict[str, Any]],
    *,
    scanned_paths: list[str] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the top-level scan report document."""
    if scanned_paths is None:
        scanned_paths = [str(item.get("path") or item.get("name") or "") for item in results]
    return {
        "tool": SCANNER_NAME,
        "version": __version__,
        "report_type": "scan",
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": utc_now_iso(),
        "scanned_paths": [str(path) for path in scanned_paths],
        "options": options or {},
        "summary": summarize_results(results),
        "results": results,
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def write_report(path: str | Path, report: dict[str, Any], fmt: str | None = None) -> Path:
    """Write a report as JSON or HTML based on ``fmt`` or the file suffix."""
    target = Path(path).expanduser()
    chosen = (fmt or "").lower().strip()
    if not chosen:
        suffix = target.suffix.lower()
        if suffix == ".json":
            chosen = "json"
        elif suffix in (".html", ".htm"):
            chosen = "html"
    if chosen not in ("json", "html"):
        raise ValueError("Report format must be 'json' or 'html' (or use a .json/.html file name).")
    content = render_json(report) if chosen == "json" else render_html(report)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


# ---------------------------------------------------------------------------
# HTML rendering
# ---------------------------------------------------------------------------

_CSS = """
:root{--bg:#070d18;--bg2:#0c1526;--panel:#101c31;--panel2:#15233d;--line:#22324f;--text:#e6edf7;--muted:#93a4bf;--accent:#2dd4bf;--accent2:#38bdf8;--critical:#f87171;--high:#fb923c;--medium:#facc15;--low:#60a5fa;--info:#94a3b8;--clean:#34d399;--suspicious:#fbbf24;--malicious:#f87171;--inconclusive:#38bdf8;--error:#c084fc;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;--sans:"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(1200px 600px at 85% -10%,rgba(45,212,191,.12),transparent 60%),radial-gradient(900px 500px at -10% 0%,rgba(56,189,248,.10),transparent 55%),var(--bg);color:var(--text);font-family:var(--sans);font-size:15px;line-height:1.55}
a{color:var(--accent2)}.topbar{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:18px 28px;border-bottom:1px solid var(--line);background:rgba(7,13,24,.85);backdrop-filter:blur(8px);position:sticky;top:0;z-index:5}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.4px;font-size:19px}.brand svg{width:30px;height:30px}.brand .scan{color:var(--accent)}.topbar .meta{color:var(--muted);font-size:12.5px;font-family:var(--mono)}
main{max-width:1180px;margin:0 auto;padding:26px 22px 60px}
.hero{display:flex;flex-wrap:wrap;gap:22px;justify-content:space-between;align-items:center;border:1px solid var(--line);border-radius:18px;padding:24px 26px;margin-bottom:18px;background:linear-gradient(135deg,var(--panel),var(--bg2));position:relative;overflow:hidden}
.hero::before{content:"";position:absolute;inset:0 auto 0 0;width:5px;background:var(--accent)}
.hero.v-malicious::before{background:var(--malicious)}.hero.v-suspicious::before{background:var(--suspicious)}.hero.v-clean::before{background:var(--clean)}.hero.v-inconclusive::before{background:var(--inconclusive)}.hero.v-error::before{background:var(--error)}
.eyebrow{margin:0 0 4px;text-transform:uppercase;letter-spacing:1.6px;font-size:11.5px;color:var(--muted);font-weight:700}
.hero h1{margin:0;font-size:30px;letter-spacing:.3px}.subtitle{margin:8px 0 0;color:var(--muted)}
.score{min-width:230px}.score-num{font-size:40px;font-weight:800;line-height:1;font-family:var(--mono)}.score-label{color:var(--muted);font-size:12px;margin:4px 0 8px;text-transform:uppercase;letter-spacing:1.2px}
.meter{height:9px;border-radius:99px;background:#1c2a44;overflow:hidden}.meter span{display:block;height:100%;border-radius:99px;background:linear-gradient(90deg,var(--accent2),var(--accent))}
.meter.sev-high span{background:linear-gradient(90deg,#f59e0b,var(--critical))}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:18px}
.card{border:1px solid var(--line);border-radius:14px;padding:14px 16px;background:var(--panel)}.card .n{font-size:24px;font-weight:750;font-family:var(--mono)}.card .l{font-size:11.5px;letter-spacing:1.1px;text-transform:uppercase;color:var(--muted);font-weight:700;margin-top:2px}
.card.c-clean .n{color:var(--clean)}.card.c-suspicious .n{color:var(--suspicious)}.card.c-malicious .n{color:var(--malicious)}.card.c-inconclusive .n{color:var(--inconclusive)}.card.c-error .n{color:var(--error)}
.file-card{border:1px solid var(--line);border-radius:18px;background:var(--panel);margin:18px 0 26px;overflow:hidden}
.file-head{display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between;padding:20px 22px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,var(--panel2),var(--panel))}
.file-head h2{margin:0;font-size:19px;word-break:break-all}.file-path{color:var(--muted);font-size:12.5px;font-family:var(--mono);word-break:break-all;margin-top:3px}
.file-body{padding:20px 22px 24px}.badge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:3px 11px;font-size:11.5px;font-weight:800;letter-spacing:.9px;border:1px solid transparent}
.badge.clean,.badge.v-clean{background:rgba(52,211,153,.13);color:var(--clean);border-color:rgba(52,211,153,.35)}
.badge.suspicious,.badge.v-suspicious{background:rgba(251,191,36,.13);color:var(--suspicious);border-color:rgba(251,191,36,.35)}
.badge.malicious,.badge.v-malicious{background:rgba(248,113,113,.14);color:var(--malicious);border-color:rgba(248,113,113,.4)}
.badge.inconclusive,.badge.v-inconclusive{background:rgba(56,189,248,.12);color:var(--inconclusive);border-color:rgba(56,189,248,.35)}
.badge.error,.badge.v-error{background:rgba(192,132,252,.13);color:var(--error);border-color:rgba(192,132,252,.35)}
.badge.critical{background:rgba(248,113,113,.16);color:var(--critical);border-color:rgba(248,113,113,.45)}
.badge.high{background:rgba(251,146,60,.15);color:var(--high);border-color:rgba(251,146,60,.4)}
.badge.medium{background:rgba(250,204,21,.13);color:var(--medium);border-color:rgba(250,204,21,.35)}
.badge.low{background:rgba(96,165,250,.13);color:var(--low);border-color:rgba(96,165,250,.35)}
.badge.info{background:rgba(148,163,184,.13);color:var(--info);border-color:rgba(148,163,184,.35)}
h3{font-size:14px;letter-spacing:1.2px;text-transform:uppercase;color:var(--muted);margin:24px 0 10px}
h3:first-child{margin-top:0}h4{margin:0;font-size:16px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:8px 18px;margin:0}
.fact{display:flex;gap:10px;border-bottom:1px dashed rgba(34,50,79,.8);padding:6px 0;font-size:13.5px}.fact dt{color:var(--muted);min-width:118px;margin:0}.fact dd{margin:0;word-break:break-all}
.mono,.fact dd.mono{font-family:var(--mono);font-size:12.5px}
.actions{margin:6px 0 0;padding-left:20px}.actions li{margin:4px 0}
.finding{border:1px solid var(--line);border-left:4px solid var(--info);border-radius:12px;padding:15px 17px;margin:12px 0;background:var(--bg2)}
.finding.sev-critical{border-left-color:var(--critical)}.finding.sev-high{border-left-color:var(--high)}.finding.sev-medium{border-left-color:var(--medium)}.finding.sev-low{border-left-color:var(--low)}.finding.sev-info{border-left-color:var(--info)}
.finding-head{display:flex;flex-wrap:wrap;gap:9px;align-items:center;margin-bottom:6px}.finding-head code{font-family:var(--mono);font-size:11.5px;color:var(--muted);background:#0a1222;border:1px solid var(--line);padding:2px 7px;border-radius:6px}
.finding-meta{color:var(--muted);font-size:12.5px;margin-bottom:7px}.finding p{margin:6px 0}
.evidence{margin-top:10px;border:1px solid var(--line);border-radius:10px;overflow:hidden}.evidence h5{margin:0;padding:8px 12px;background:rgba(56,189,248,.07);font-size:11.5px;letter-spacing:1.1px;text-transform:uppercase;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px 12px;border-top:1px solid var(--line);vertical-align:top;word-break:break-word}th{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.9px;background:rgba(255,255,255,.02)}
td.mono{font-family:var(--mono);font-size:12px}
.remediation{margin-top:10px;padding:9px 12px;border-radius:9px;background:rgba(45,212,191,.06);border:1px solid rgba(45,212,191,.2);font-size:13.5px}
.empty{border:1px dashed var(--line);border-radius:12px;padding:16px 18px;color:var(--muted);background:rgba(255,255,255,.015)}
.limits{margin:6px 0 0;padding-left:20px;color:#c7d3e6;font-size:13.5px}.limits li{margin:3px 0}
.chips{display:flex;flex-wrap:wrap;gap:7px;margin:4px 0 10px}.chip{font-size:12px;border:1px solid var(--line);background:#0b1527;border-radius:999px;padding:3px 10px;color:#c7d3e6}
details{margin-top:14px;border:1px solid var(--line);border-radius:12px;background:var(--bg2)}summary{cursor:pointer;padding:11px 15px;font-weight:650;color:#cfdbee}details[open] summary{border-bottom:1px solid var(--line)}.details-body{padding:14px 16px}
pre{margin:0;white-space:pre-wrap;word-break:break-word;font-family:var(--mono);font-size:12px;color:#c7d3e6;max-height:420px;overflow:auto}
footer{max-width:1180px;margin:0 auto;padding:22px;color:var(--muted);font-size:12.5px;border-top:1px solid var(--line)}
@media (max-width:640px){.topbar{padding:14px 16px}.hero{padding:18px}.file-head,.file-body{padding:15px}.facts{grid-template-columns:1fr}}
@media print{body{background:#fff;color:#111}.topbar{position:static}.file-card,.finding,.card,.hero{break-inside:avoid}}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _badge(text: Any, kind: str) -> str:
    return f'<span class="badge {_e(kind)}">{_e(text)}</span>'


def _typed_badge(text: Any) -> str:
    value = str(text or "INFO").upper()
    return f'<span class="badge {_e(value.lower())}">{_e(value)}</span>'


def _verdict_badge(text: Any) -> str:
    value = str(text or "INCONCLUSIVE").upper()
    return f'<span class="badge v-{_e(value.lower())}">{_e(value)}</span>'


def _risk_meter(score: Any) -> str:
    try:
        value = max(0, min(100, int(score)))
    except (TypeError, ValueError):
        value = 0
    cls = "meter sev-high" if value >= 60 else "meter"
    return f'<div class="{cls}"><span style="width:{value}%"></span></div>'


def _facts(items: list[tuple[str, str, bool]]) -> str:
    rows = []
    for label, value, mono in items:
        cls = ' class="mono"' if mono else ""
        rows.append(f'<div class="fact"><dt>{_e(label)}</dt><dd{cls}>{_e(value)}</dd></div>')
    return '<dl class="facts">' + "".join(rows) + "</dl>"


def _table(headers: list[str], rows: list[list[str]], *, mono_cols: tuple[int, ...] = ()) -> str:
    if not rows:
        return ""
    head = "".join(f"<th>{_e(item)}</th>" for item in headers)
    body = []
    for row in rows:
        cells = []
        for index, value in enumerate(row):
            cls = ' class="mono"' if index in mono_cols else ""
            cells.append(f"<td{cls}>{_e(value)}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _render_finding(finding: dict[str, Any]) -> str:
    severity = str(finding.get("severity", "INFO")).upper()
    sev_class = severity.lower()
    evidence = finding.get("evidence") or []
    evidence_rows = []
    for item in evidence:
        if isinstance(item, dict):
            evidence_rows.append(
                [
                    str(item.get("summary", "")),
                    str(item.get("location", "")),
                    str(item.get("detail", "")),
                ]
            )
    evidence_html = ""
    if evidence_rows:
        evidence_html = (
            '<div class="evidence"><h5>Technical evidence</h5>'
            + _table(["Observation", "Location", "Detail"], evidence_rows, mono_cols=())
            + "</div>"
        )
    remediation = str(finding.get("remediation", "") or "")
    remediation_html = (
        f'<p class="remediation"><strong>Recommended action:</strong> {_e(remediation)}</p>'
        if remediation
        else ""
    )
    meta_bits = [
        f"Category: {finding.get('category', 'unknown')}",
        f"Confidence: {finding.get('confidence', 'unknown')}",
        f"Score: {finding.get('score', 0)}",
    ]
    if finding.get("source") and finding.get("source") != "ratscan":
        meta_bits.append(f"Source: {finding.get('source')}")
    location_bits = []
    if finding.get("location"):
        location_bits.append(f"Location: {finding.get('location')}")
    if finding.get("class"):
        location_bits.append(f"Class: {finding.get('class')}")
    if finding.get("method"):
        location_bits.append(f"Method: {finding.get('method')}")
    return f"""
<article class="finding sev-{_e(sev_class)}">
  <div class="finding-head">{_typed_badge(severity)}<h4>{_e(finding.get("name", "Unnamed finding"))}</h4><code>{_e(finding.get("id", ""))}</code></div>
  <div class="finding-meta">{_e(" &middot; ".join(meta_bits)).replace("&amp;middot;", "&middot;")}</div>
  {f'<div class="finding-meta">{_e(" &middot; ".join(location_bits)).replace("&amp;middot;", "&middot;")}</div>' if location_bits else ""}
  <p>{_e(finding.get("explanation", ""))}</p>
  {evidence_html}
  {remediation_html}
</article>"""


def _render_minecraft(meta: dict[str, Any]) -> str:
    mc = meta.get("minecraft") if isinstance(meta, dict) else None
    if not isinstance(mc, dict) or not mc.get("detected") and not mc.get("stats"):
        return ""
    parts: list[str] = []
    platforms = mc.get("platforms") or []
    if platforms:
        chips = "".join(f'<span class="chip">{_e(item)}</span>' for item in platforms)
        parts.append(f"<h3>Minecraft metadata</h3><div class='chips'>{chips}</div>")
    mod_rows = []
    for mod in mc.get("mods") or []:
        if not isinstance(mod, dict):
            continue
        entrypoints = mod.get("entrypoints") or {}
        entry_text = "; ".join(
            f"{key}: {', '.join(str(v) for v in values) if isinstance(values, list) else values}"
            for key, values in entrypoints.items()
        )
        deps = mod.get("dependencies") or {}
        dep_text = ", ".join(str(key) for key in deps) if isinstance(deps, dict) else ""
        mod_rows.append(
            [
                str(mod.get("platform", "")),
                str(mod.get("name", "")),
                str(mod.get("id", "")),
                str(mod.get("version", "")),
                ", ".join(str(v) for v in mod.get("minecraft_versions") or []),
                entry_text or dep_text,
            ]
        )
    if mod_rows:
        parts.append(
            _table(
                ["Platform", "Name", "Mod ID", "Version", "Minecraft", "Entrypoints / deps"],
                mod_rows,
            )
        )
    plugin_rows = []
    for plugin in mc.get("plugins") or []:
        if not isinstance(plugin, dict):
            continue
        plugin_rows.append(
            [
                str(plugin.get("platform", "")),
                str(plugin.get("name", "")),
                str(plugin.get("version", "")),
                str(plugin.get("main", "")),
                str(plugin.get("api_version", "")),
                str(plugin.get("commands") or "")[:160],
            ]
        )
    if plugin_rows:
        parts.append(
            "<h3>Plugin descriptor</h3>"
            + _table(
                ["Platform", "Name", "Version", "Main class", "API version", "Commands"],
                plugin_rows,
            )
        )
    issues = mc.get("issues") or []
    if issues:
        issue_rows = [
            [str(i.get("file", "")), str(i.get("archive", "")), str(i.get("message", ""))]
            for i in issues
            if isinstance(i, dict)
        ]
        parts.append("<h3>Metadata issues</h3>" + _table(["File", "Archive", "Issue"], issue_rows))
    signed = mc.get("signed")
    if signed is not None:
        signature_text = (
            "Signature files present (presence only, not cryptographically verified)"
            if signed
            else "No JAR signature files found"
        )
        parts.append(f"<p class='finding-meta'>{_e(signature_text)}</p>")
    obf = mc.get("obfuscation")
    if isinstance(obf, dict):
        indicator_text = (
            ", ".join(
                str(item.get("name", ""))
                for item in obf.get("indicators") or []
                if isinstance(item, dict)
            )
            or "none"
        )
        parts.append(
            "<h3>Obfuscation assessment</h3>"
            + _facts(
                [
                    ("Level", str(obf.get("level", "minimal")), False),
                    ("Score", f"{obf.get('score', 0)} / 100", False),
                    ("Indicators", indicator_text, False),
                ]
            )
        )
    stats = mc.get("stats")
    if isinstance(stats, dict):
        parts.append(
            "<h3>Java content</h3>"
            + _facts(
                [
                    ("Classes analyzed", str(stats.get("classes", 0)), False),
                    ("Metadata files", str(stats.get("metadata_files", 0)), False),
                    ("Class parse failures", str(stats.get("parse_failures", 0)), False),
                ]
            )
        )
    return "".join(parts)


def _render_archives(meta: dict[str, Any]) -> str:
    archives = meta.get("archives") or []
    if not isinstance(archives, list) or not archives:
        return ""
    rows = []
    for item in archives:
        if not isinstance(item, dict):
            continue
        rows.append(
            [
                str(item.get("label", "")),
                str(item.get("depth", 0)),
                str(item.get("entries", 0)),
                str(item.get("entries_analyzed", 0)),
                str(item.get("entries_skipped", 0)),
                _format_bytes(item.get("uncompressed_bytes", 0)),
                str(item.get("nested_archives", 0)),
                "yes" if item.get("truncated") else "no",
            ]
        )
    return "<h3>Archive inspection</h3>" + _table(
        ["Archive", "Depth", "Entries", "Read", "Skipped", "Read size", "Nested", "Truncated"], rows
    )


def _render_pe(meta: dict[str, Any]) -> str:
    pe = meta.get("pe") if isinstance(meta, dict) else None
    if not isinstance(pe, dict):
        return ""
    if pe.get("parse_error"):
        return (
            "<h3>PE structure</h3><div class='empty'>PE headers could not be parsed: "
            + _e(pe.get("parse_error"))
            + "</div>"
        )
    parts = ["<h3>Windows PE structure</h3>"]
    parts.append(
        _facts(
            [
                ("Architecture", str(pe.get("machine_name", "")), False),
                ("Format", "PE32+" if pe.get("is_pe32_plus") else "PE32", False),
                ("Subsystem", str(pe.get("subsystem_name", "")), False),
                ("DLL", "yes" if pe.get("is_dll") else "no", False),
                (".NET assembly", "yes (IL not analyzed)" if pe.get("dotnet") else "no", False),
                ("Entry point RVA", f"0x{int(pe.get('entry_point_rva', 0) or 0):x}", True),
                ("Image base", f"0x{int(pe.get('image_base', 0) or 0):x}", True),
                ("Compiled (header)", str(pe.get("timestamp_iso") or "unknown"), False),
                ("Imports", str(pe.get("import_count", 0)), False),
                ("Exports", str(pe.get("export_count", 0)), False),
                (
                    "Authenticode table",
                    "present (not verified)" if pe.get("signed") else "absent",
                    False,
                ),
                ("Overlay", _format_bytes(pe.get("overlay_size", 0)), False),
            ]
        )
    )
    sections = pe.get("sections") or []
    if sections:
        rows = [
            [
                str(sec.get("name", "")),
                f"0x{int(sec.get('virtual_address', 0) or 0):x}",
                str(sec.get("raw_size", 0)),
                str(sec.get("permissions", "")),
                f"{sec.get('entropy', 0):.2f}"
                if isinstance(sec.get("entropy"), (int, float))
                else str(sec.get("entropy", "")),
            ]
            for sec in sections
            if isinstance(sec, dict)
        ]
        parts.append(
            "<h3>Sections</h3>"
            + _table(["Section", "RVA", "Raw size", "Permissions", "Entropy"], rows)
        )
    imports = pe.get("imports") or {}
    if isinstance(imports, dict) and imports:
        rows = []
        for dll, functions in imports.items():
            if not isinstance(functions, list):
                continue
            rows.append(
                [
                    str(dll),
                    ", ".join(str(fn) for fn in functions[:40])
                    + (" ..." if len(functions) > 40 else ""),
                ]
            )
        parts.append(
            "<details><summary>Imported functions</summary><div class='details-body'>"
            + _table(["DLL", "Functions"], rows)
            + "</div></details>"
        )
    return "".join(parts)


def _render_java_only(meta: dict[str, Any]) -> str:
    java = meta.get("java") if isinstance(meta, dict) else None
    if not isinstance(java, dict):
        return ""
    return "<h3>Java content</h3>" + _facts(
        [
            ("Classes analyzed", str(java.get("classes", 0)), False),
            ("Class parse failures", str(java.get("parse_failures", 0)), False),
        ]
    )


def _render_file(result: dict[str, Any]) -> str:
    verdict = str(result.get("verdict", "INCONCLUSIVE")).upper()
    findings = result.get("findings") or []
    score = (
        int(result.get("risk_score", 0) or 0) if str(result.get("risk_score", 0)).isdigit() else 0
    )

    facts = [
        ("File name", str(result.get("name", "")), False),
        ("Path", str(result.get("path", "")), True),
        (
            "Size",
            f"{_format_bytes(result.get('size_bytes', 0))} ({result.get('size_bytes', 0)} bytes)",
            False,
        ),
        ("SHA-256", str(result.get("sha256") or "not calculated"), True),
        ("File type", str(result.get("type", "Unknown")), False),
        ("Format code", str(result.get("format", "unknown")), True),
        ("Verdict", verdict, False),
        ("Risk score", f"{score} / 100", False),
        ("Verdict confidence", str(result.get("confidence", "")), False),
        ("Analysis coverage", str(result.get("coverage", "none")), False),
        ("Scanned at", str(result.get("timestamp", "")), False),
        ("Scan duration", f"{result.get('duration_ms', 0)} ms", False),
        ("Scanner version", str(result.get("scanner_version", "")), False),
        ("Rules version", str(result.get("rules_version", "")), False),
        (
            "Result source",
            "Cached history entry (unchanged file, same rules/config)"
            if result.get("from_cache")
            else "Live scan",
            False,
        ),
    ]
    facts_html = _facts(facts)

    actions = result.get("recommended_actions") or []
    actions_html = ""
    if actions:
        actions_html = (
            "<h3>Recommended actions</h3><ul class='actions'>"
            + "".join(f"<li>{_e(a)}</li>" for a in actions)
            + "</ul>"
        )

    if findings:
        findings_html = (
            "<h3>Findings ("
            + str(len(findings))
            + ")</h3>"
            + "".join(_render_finding(f) for f in findings if isinstance(f, dict))
        )
    elif verdict == "CLEAN":
        findings_html = (
            "<h3>Findings</h3><div class='empty'>No malicious or suspicious indicators were found by static analysis. "
            "This does not prove the file is safe; review the analysis capabilities and limitations below.</div>"
        )
    elif verdict == "ERROR":
        findings_html = (
            "<h3>Findings</h3><div class='empty'>The scan failed: "
            + _e(result.get("error") or "unknown error")
            + "</div>"
        )
    else:
        findings_html = "<h3>Findings</h3><div class='empty'>No rule matched, but the analysis was not complete enough for a CLEAN verdict. Treat the file as unverified.</div>"

    breakdown = result.get("severity_breakdown") or {}
    breakdown_chips = "".join(
        f'<span class="chip">{_e(key)}: {_e(breakdown.get(key, 0))}</span>' for key in SEVERITY_KEYS
    )

    capabilities = result.get("capabilities") or []
    capabilities_html = (
        "".join(f'<span class="chip">{_e(item)}</span>' for item in capabilities)
        or '<span class="chip">No deep analysis was performed</span>'
    )
    analyzers = result.get("analyzers_used") or []
    engine_rows = []
    for engine in result.get("engines") or []:
        if isinstance(engine, dict):
            engine_rows.append(
                [
                    str(engine.get("name", "")),
                    "yes" if engine.get("available") else "no",
                    "yes" if engine.get("enabled") else "no",
                    "yes" if engine.get("used") else "no",
                    str(engine.get("detail", "")),
                ]
            )
    engine_html = (
        "<h3>Optional engines</h3>"
        + _table(["Engine", "Available", "Enabled", "Used", "Detail"], engine_rows)
        if engine_rows
        else ""
    )
    limitations = result.get("limitations") or []
    limitations_html = (
        "<h3>Analysis limitations</h3><ul class='limits'>"
        + "".join(f"<li>{_e(item)}</li>" for item in limitations or ["None recorded."])
        + "</ul>"
    )

    metadata = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
    technical = (
        _render_minecraft(metadata)
        + _render_archives(metadata)
        + _render_pe(metadata)
        + _render_java_only(metadata)
    )
    raw_meta = json.dumps(metadata, indent=2, ensure_ascii=False) if metadata else "{}"

    return f"""
<section class="file-card" id="file-{_e(result.get("scan_id", ""))}">
  <div class="file-head">
    <div>
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">{_verdict_badge(verdict)}<h2>{_e(result.get("name", "Unknown file"))}</h2></div>
      <div class="file-path">{_e(result.get("path", ""))}</div>
    </div>
    <div class="score" style="min-width:200px">
      <div class="score-num">{score}<span style="font-size:15px;color:var(--muted)"> / 100</span></div>
      <div class="score-label">Risk score</div>
      {_risk_meter(score)}
    </div>
  </div>
  <div class="file-body">
    {facts_html}
    {actions_html}
    {findings_html}
    <h3>Severity breakdown</h3><div class="chips">{breakdown_chips}</div>
    <h3>Analysis coverage</h3>
    <div class="chips">{capabilities_html}</div>
    <p class="finding-meta">Analyzers used: {_e(", ".join(str(a) for a in analyzers) or "none")}</p>
    {engine_html}
    {limitations_html}
    <h3>Technical details</h3>
    {technical}
    <details><summary>Raw technical metadata (JSON)</summary><div class="details-body"><pre>{_e(raw_meta[:60000])}</pre></div></details>
  </div>
</section>"""


def render_html(report: dict[str, Any]) -> str:
    """Render a full standalone HTML report."""
    summary = report.get("summary") or summarize_results(report.get("results") or [])
    results = report.get("results") or []
    overall = str(summary.get("overall_verdict", "INCONCLUSIVE")).upper()
    overall_class = overall.lower()
    max_risk = int(summary.get("max_risk_score", 0) or 0)
    cards = "".join(
        f'<div class="card c-{key.lower()}"><div class="n">{_e(summary.get(key.lower(), 0))}</div><div class="l">{_e(key.title())}</div></div>'
        for key in VERDICT_KEYS
    )
    severity_cards = "".join(
        f'<div class="card"><div class="n">{_e((summary.get("severity_breakdown") or {}).get(key, 0))}</div><div class="l">{_e(key.title())} findings</div></div>'
        for key in SEVERITY_KEYS
    )
    file_sections = "".join(_render_file(item) for item in results if isinstance(item, dict))
    if not file_sections:
        file_sections = '<div class="empty">No scan results are included in this report.</div>'
    title = f"RATScan Report - {overall}"
    generated = report.get("generated_at", "")
    version = report.get("version", __version__)
    scanned = report.get("scanned_paths") or []
    scanned_html = ""
    if scanned:
        scanned_html = (
            "<h3>Scanned paths</h3><ul class='limits'>"
            + "".join(f"<li><code>{_e(path)}</code></li>" for path in scanned[:50])
            + "</ul>"
        )
    logo = (
        '<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
        '<path d="M16 2.5 27 6.8v8.4c0 6.8-4.4 11.8-11 14.3C9.4 27 5 22 5 15.2V6.8L16 2.5Z" fill="#0b1527" stroke="#2dd4bf" stroke-width="1.6"/>'
        '<path d="M10.5 15.5h3.2l1.6-3.4 2 6.8 1.6-3.4h2.6" stroke="#38bdf8" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>'
        "</svg>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="RATScan {_e(version)}">
<title>{_e(title)}</title>
<style>{_CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="brand">{logo}<span>RAT<span class="scan">Scan</span></span></div>
  <div class="meta">RATScan {_e(version)} &middot; report generated {_e(generated)} &middot; schema {_e(report.get("schema_version", REPORT_SCHEMA_VERSION))}</div>
</header>
<main>
  <section class="hero v-{_e(overall_class)}">
    <div>
      <p class="eyebrow">Static malware scan report</p>
      <h1>Overall verdict: {_e(overall)}</h1>
      <p class="subtitle">{_e(summary.get("files", 0))} file(s) analyzed &middot; {_e(summary.get("total_findings", 0))} finding(s) &middot; {_e(summary.get("total_duration_ms", 0))} ms total scan time</p>
    </div>
    <div class="score">
      <div class="score-num">{max_risk}<span style="font-size:15px;color:var(--muted)"> / 100</span></div>
      <div class="score-label">Highest risk score</div>
      {_risk_meter(max_risk)}
    </div>
  </section>
  <section class="cards">{cards}</section>
  <section class="cards">{severity_cards}</section>
  {scanned_html}
  {file_sections}
</main>
<footer>
  <strong>RATScan {_e(version)}</strong> &middot; Static analysis only: scanned files are never executed and never uploaded.
  A CLEAN result means no configured indicator matched after deep analysis of the file; it is not proof of safety.
  Reports may contain short excerpts of suspicious strings from the scanned file; review before sharing.
</footer>
</body>
</html>
"""

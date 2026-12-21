"""Self-contained HTML report: one file, no JavaScript, no external resources, strict CSP, print-friendly.

Safety: the session is converted to plain data and passed through ``scrub_obj`` ONCE at the entry point; every
value is then HTML-escaped on output. Reports therefore cannot carry secrets or markup injected by scanned files.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

from core import APP_NAME, VERSION
from core import compare, mitre
from core.redaction import scrub_obj

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLOR = {"CRITICAL": "#ff3b4e", "HIGH": "#ff7a1a", "MEDIUM": "#f5c542", "LOW": "#4da3ff", "INFO": "#8d929b"}
GRADE_TEXT = {"Excellent": "Strong posture; keep monitoring.", "Good": "Solid posture with minor gaps.",
              "Fair": "Notable weaknesses that should be planned for remediation.",
              "Poor": "Significant weaknesses; prompt remediation is recommended.",
              "Critical": "Severe weaknesses; immediate action is required."}

CSS = """
:root{--bg:#0b0b0d;--panel:#141518;--panel2:#1b1d21;--line:#2b2e34;--text:#e8e9ec;--muted:#8d929b;--orange:#ff7a1a;--green:#3ddc84;--red:#ff4d4f}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:32px 24px 64px}
header.top{display:flex;align-items:center;gap:16px;border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:8px}
header.top h1{margin:0;font-size:26px;letter-spacing:3px}header.top .sub{color:var(--muted);font-size:13px;letter-spacing:1px}
.meta{margin-left:auto;text-align:right;color:var(--muted);font-size:13px}
nav{display:flex;flex-wrap:wrap;gap:6px 18px;margin:14px 0 28px;font-size:13px}nav a{color:var(--muted);text-decoration:none}nav a:hover{color:var(--orange)}
h2{font-size:12px;letter-spacing:2px;color:var(--orange);text-transform:uppercase;margin:36px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:12px 0}
.grid{display:grid;gap:14px}.g-summary{grid-template-columns:200px 1fr}.g-stats{grid-template-columns:repeat(5,1fr)}.g-2{grid-template-columns:1fr 1fr}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}.stat b{display:block;font-size:26px;line-height:1.1}.stat span{color:var(--muted);font-size:12px;letter-spacing:1px;text-transform:uppercase}
.gauge{text-align:center}.gauge svg{width:170px;height:170px}.gauge .grade{margin-top:-8px;letter-spacing:2px;color:var(--muted);font-size:12px;text-transform:uppercase}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--panel2);margin:8px 0}.bar i{display:block;height:100%}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;color:var(--muted);font-size:13px}.legend i{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
table{width:100%;border-collapse:collapse;font-size:14px}th{color:var(--muted);font-size:11px;letter-spacing:1px;text-transform:uppercase;text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid var(--panel2);vertical-align:top}tr:last-child td{border-bottom:0}td.k{color:var(--muted);width:34%}
.badge{display:inline-block;padding:1px 9px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:1px;white-space:nowrap}
.ok{color:var(--green)}.bad{color:var(--red)}.warn{color:#f5c542}.muted{color:var(--muted)}
article.f{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--muted);border-radius:8px;padding:14px 18px;margin:12px 0;break-inside:avoid}
article.f h3{margin:0 0 4px;font-size:16px}article.f .id{color:var(--muted);font-size:12px}
.lbl{margin:12px 0 2px;color:var(--muted);font-size:11px;letter-spacing:1.5px;text-transform:uppercase}
pre.ev{margin:0;background:#0f1013;border:1px solid var(--line);border-radius:6px;padding:8px 10px;font:12.5px/1.5 Consolas,"Cascadia Mono",monospace;white-space:pre-wrap;word-break:break-all;color:#cfd2d8}
.rec{color:var(--green)}.ref{color:var(--orange);font-size:13px}
details{margin:10px 0}summary{cursor:pointer;color:var(--muted)}summary:hover{color:var(--text)}
ol.actions{padding-left:20px}ol.actions li{margin:8px 0}
.tac{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px}.tac>div{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:10px}
.tac h4{margin:0 0 8px;font-size:11px;letter-spacing:1.5px;color:var(--muted);text-transform:uppercase}.chip{display:inline-block;margin:2px 3px 2px 0;padding:2px 8px;border-radius:5px;font:700 11px Consolas,monospace;border:1px solid}
.delta{font-size:34px;font-weight:700}.up{color:var(--green)}.down{color:var(--red)}ul.diff{margin:6px 0 0;padding-left:18px}
footer{margin-top:48px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
.notice{border-left:4px solid var(--orange);background:#2a1d10;border-radius:6px;padding:10px 14px;margin:12px 0;font-size:14px}
@media (max-width:760px){.g-summary,.g-stats,.g-2{grid-template-columns:1fr 1fr}.g-summary{grid-template-columns:1fr}.meta{display:none}}
@media print{body{background:#fff;color:#111}.card,.stat,article.f{background:#fff;border-color:#bbb}pre.ev{background:#f4f4f4;color:#111;border-color:#ccc}
h2{color:#b85410}.muted,td.k,th,.legend,.meta,nav{color:#555}nav{display:none}.rec{color:#17713c}.ref{color:#b85410}.notice{background:#fff3e6}.wrap{padding:0}
details:not([open])>*:not(summary){display:block}}
"""

e = html.escape


def _fmt_ts(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, TypeError):
        return iso or "–"


def _badge(text: str, color: str) -> str:
    return f'<span class="badge" style="background:{color}26;color:{color}">{e(text)}</span>'


def _kv(rows: list[tuple[str, object]]) -> str:
    body = "".join(f'<tr><td class="k">{e(str(k))}</td><td>{v if isinstance(v, _Raw) else e("–" if v in (None, "") else str(v))}</td></tr>' for k, v in rows)
    return f"<table>{body}</table>"


class _Raw(str):
    """Marks pre-escaped markup built in this module (never user data)."""


def _yn(v, good_when_true: bool = True) -> _Raw:
    if v is None:
        return _Raw('<span class="muted">unknown</span>')
    ok = bool(v) == good_when_true
    return _Raw(f'<span class="{"ok" if ok else "bad"}">{"Yes" if v else "No"}</span>')


def _gauge(score: int) -> str:
    color = "#3ddc84" if score >= 75 else "#ff7a1a" if score >= 50 else "#ff4d4f"
    c = 2 * 3.14159265 * 54
    arc = c * 0.75
    return (f'<svg viewBox="0 0 140 140" role="img" aria-label="Security score {score} of 100"><g transform="rotate(135 70 70)" fill="none" stroke-width="12" stroke-linecap="round">'
            f'<circle cx="70" cy="70" r="54" stroke="#23262b" stroke-dasharray="{arc:.1f} {c:.1f}"/>'
            f'<circle cx="70" cy="70" r="54" stroke="{color}" stroke-dasharray="{arc * score / 100:.1f} {c:.1f}"/></g>'
            f'<text x="70" y="78" text-anchor="middle" font-size="38" font-weight="700" fill="currentColor">{score}</text>'
            f'<text x="70" y="98" text-anchor="middle" font-size="10" fill="#8d929b">OUT OF 100</text></svg>')


def _sev_bar(counts: dict) -> str:
    total = sum(counts.values())
    segs = "".join(f'<i style="width:{100 * counts[s] / total:.2f}%;background:{SEV_COLOR[s]}"></i>' for s in SEV_ORDER if counts.get(s)) if total else ""
    legend = "".join(f'<span><i style="background:{SEV_COLOR[s]}"></i>{s.title()} {counts.get(s, 0)}</span>' for s in SEV_ORDER)
    return f'<div class="bar" role="img" aria-label="Open findings by severity">{segs}</div><div class="legend">{legend}</div>'


def _finding(f: dict) -> str:
    col = SEV_COLOR[f["severity"]]
    ev = f'<div class="lbl">Evidence (redacted)</div><pre class="ev">{e(chr(10).join(f["evidence"]))}</pre>' if f["evidence"] else ""
    imp = f'<div class="lbl">Potential impact</div><div>{e(f["impact"])}</div>' if f["impact"] else ""
    rec = f'<div class="lbl">Recommendation</div><div class="rec">{e(f["recommendation"])}</div>' if f["recommendation"] else ""
    ref = f'<div class="lbl">Reference</div><div class="ref">{e(f["reference"])}</div>' if f["reference"] else ""
    return (f'<article class="f" style="border-left-color:{col}" id="{e(f["id"])}"><h3>{e(f["title"])}</h3>'
            f'<div>{_badge(f["severity"], col)} <span class="id">{e(f["id"])} · {e(f["module"])}</span></div>'
            f'<p>{e(f["description"])}</p>{ev}{imp}{rec}{ref}</article>')


def _actions(fails: list[dict], limit: int = 10) -> list[tuple[str, str, list[str]]]:
    """Group failed findings by recommendation -> (recommendation, top severity, finding ids)."""
    groups: dict[str, tuple[int, list[str]]] = {}
    for f in fails:
        if not f["recommendation"]:
            continue
        rank, ids = groups.get(f["recommendation"], (9, []))
        groups[f["recommendation"]] = (min(rank, SEV_ORDER.index(f["severity"])), ids + [f["id"]])
    ranked = sorted(groups.items(), key=lambda kv: (kv[1][0], -len(kv[1][1])))
    return [(rec, SEV_ORDER[r], ids) for rec, (r, ids) in ranked[:limit]]


def _module_status(m: dict) -> _Raw:
    fl = [f for f in m["findings"] if f["status"] == "FAIL"]
    if m["error"]:
        return _Raw('<span class="bad">module error</span>')
    if any(f["status"] == "ERROR" for f in m["findings"]):
        return _Raw('<span class="warn">partial coverage</span>' + (f' · {len(fl)} issue(s)' if fl else ""))
    return _Raw(f'<span class="bad">{len(fl)} issue(s)</span>') if fl else _Raw('<span class="ok">clean</span>')


def _system_section(sysd: dict) -> str:
    if not sysd:
        return '<div class="card muted">System information module was not part of this analysis.</div>'
    w, m, u, uac, fw, df = (sysd.get(k) or {} for k in ("windows", "memory", "user", "uac", "firewall", "defender"))
    os_rows = [("Computer", sysd.get("hostname")), ("Windows", f'{w.get("product")} {w.get("display_version") or ""}'.strip()),
               ("Build", f'{w.get("build")}.{w.get("ubr")}'), ("Architecture", sysd.get("architecture")), ("Processor", sysd.get("processor")),
               ("Memory", f'{m.get("total_mb", 0) / 1024:.1f} GB' if m else None)]
    sec_rows = [("User", f'{u.get("domain")}\\{u.get("name")}'), ("User SID", u.get("sid")), ("Elevated session", _yn(sysd.get("is_admin"))),
                ("UAC enabled", _yn(uac.get("enabled"))), ("UAC admin prompt", uac.get("admin_prompt_text")),
                *[(f"Firewall ({k})", _yn(v)) for k, v in fw.items()],
                ("Defender real-time", _yn(df.get("RealTimeProtectionEnabled"))), ("Defender tamper protection", _yn(df.get("IsTamperProtected")))]
    nets = "".join(f'<tr><td class="k">{e(str(i.get("name")))}</td><td>{e(", ".join(i.get("ipv4") or ["no IPv4"]))} · {e(str(i.get("status")))}</td></tr>'
                   for i in sysd.get("network", []))
    return (f'<div class="grid g-2"><div class="card">{_kv(os_rows)}</div><div class="card">{_kv(sec_rows)}</div></div>'
            + (f'<div class="card"><table>{nets}</table></div>' if nets else ""))


def to_html(session, baseline: dict | None = None) -> str:
    d = scrub_obj(session.to_dict())
    mods = d["modules"]
    sc = d["score"] or {"score": 0, "grade": "Critical", "counts": {s: 0 for s in SEV_ORDER}, "passed": 0, "errors": 0, "penalties": {}}
    findings = [f for m in mods for f in m["findings"]]
    fails = sorted((f for f in findings if f["status"] == "FAIL"), key=lambda f: (SEV_ORDER.index(f["severity"]), f["id"]))
    others = [f for f in findings if f["status"] != "FAIL"]
    sysd = next((m["data"] for m in mods if m["module"] == "system_info"), {})
    counts = sc["counts"]
    host = sysd.get("hostname") or "this host"
    w = sysd.get("windows") or {}
    n_issues = len(fails)

    top = [f'<li><b>{e(f["title"])}</b> {_badge(f["severity"], SEV_COLOR[f["severity"]])}</li>' for f in fails[:5]]
    notes = []
    if not d["elevated"]:
        notes.append("The analysis ran <b>without Administrator rights</b>: Security log, Defender exclusions and parts of the policy audit have limited coverage.")
    if sc["errors"]:
        notes.append(f'{sc["errors"]} check(s) could not run; the score reflects only the checks that completed.')
    if d["cancelled"]:
        notes.append("The analysis was cancelled before all modules finished.")
    summary = (f'<p><b>{APP_NAME}</b> analyzed <b>{len(mods)}</b> module(s) on <b>{e(host)}</b>'
               f'{" (" + e(str(w.get("product"))) + ", build " + e(str(w.get("build"))) + ")" if w.get("product") else ""}. '
               f'It found <b>{n_issues}</b> open finding(s) — {counts["CRITICAL"]} critical, {counts["HIGH"]} high, {counts["MEDIUM"]} medium, {counts["LOW"]} low — '
               f'and verified <b>{sc["passed"]}</b> control(s) as correctly configured.</p>'
               f'<p><b>Assessment: {e(sc["grade"])}.</b> {e(GRADE_TEXT.get(sc["grade"], ""))}</p>'
               + (f'<div class="lbl">Most severe findings</div><ul>{"".join(top)}</ul>' if top else '<p class="ok">No open findings were detected.</p>')
               + "".join(f'<div class="notice">{n}</div>' for n in notes))

    stats = "".join(f'<div class="stat"><b style="color:{c}">{v}</b><span>{t}</span></div>' for t, v, c in (
        ("Open findings", n_issues, "#e8e9ec"), ("Critical", counts["CRITICAL"], SEV_COLOR["CRITICAL"]), ("High", counts["HIGH"], SEV_COLOR["HIGH"]),
        ("Checks passed", sc["passed"], "#3ddc84"), ("Not verified", sc["errors"], "#f5c542" if sc["errors"] else "#8d929b")))

    mod_rows = "".join(f'<tr><td>{e(m["title"])}</td><td>{_module_status(m)}</td><td>{len(m["findings"])}</td><td>{m["duration_s"]}s</td></tr>' for m in mods)
    actions = "".join(f'<li>{_badge(sev, SEV_COLOR[sev])} {e(rec)} <span class="muted">({e(", ".join(ids[:4]))}{"…" if len(ids) > 4 else ""})</span></li>'
                      for rec, sev, ids in _actions(fails))
    pen = sc.get("penalties", {})
    method = ("<p>Only findings with status <b>FAIL</b> reduce the score. For each severity the penalty is "
              "<code>min(cap, weight × number of failed findings)</code> and <code>score = max(0, 100 − Σ penalties)</code>.</p>"
              "<table><tr><th>Severity</th><th>Weight</th><th>Cap</th><th>Failed</th><th>Penalty</th></tr>"
              + "".join(f'<tr><td>{s.title()}</td><td>{w_}</td><td>{c_}</td><td>{counts.get(s, 0)}</td><td>{pen.get(s, 0)}</td></tr>'
                        for s, w_, c_ in (("CRITICAL", 20, 60), ("HIGH", 8, 40), ("MEDIUM", 3, 20), ("LOW", 1, 8)))
              + "</table><p class='muted'>Grades: ≥90 Excellent · 75–89 Good · 50–74 Fair · 25–49 Poor · &lt;25 Critical. "
                "PASS, INFO and ERROR results never reduce the score; simulation results (Credential Exposure) are informational.</p>")
    passed_rows = "".join(f'<tr><td>{e(f["id"])}</td><td>{e(f["title"])}</td><td>{_badge(f["status"], {"PASS": "#3ddc84", "ERROR": "#f5c542", "INFO": "#8d929b"}.get(f["status"], "#8d929b"))}</td>'
                          f'<td class="muted">{e((f["description"] if f["status"] != "PASS" else "")[:160])}</td></tr>' for f in others)

    ex = mitre.exposure(fails)
    tactics_html = "".join(
        f'<div><h4>{e(t)}</h4>' + "".join(
            f'<span class="chip" title="{e(x["name"])} — {e(", ".join(x["findings"][:6]))}" style="color:{SEV_COLOR[x["severity"]]};border-color:{SEV_COLOR[x["severity"]]}66;background:{SEV_COLOR[x["severity"]]}1a">{e(x["id"])}</span>'
            for x in xs) + "</div>" for t, xs in ex["tactics"].items())
    mitre_section = (f'<h2 id="mitre">MITRE ATT&amp;CK exposure</h2><div class="card"><p class="muted" style="margin-top:0">{ex["techniques"]} technique(s) across {ex["tactic_count"]} tactic(s) are '
                     f'exposed by open findings. Hover a chip for the technique name and the findings behind it.</p><div class="tac">{tactics_html}</div></div>') if ex["techniques"] else ""
    diff_section = ""
    if baseline:
        df = compare.diff_reports(baseline, d)
        dl = df.delta or 0
        li = lambda items, sign, col: "".join(f'<li><span style="color:{col}">{sign}</span> {_badge(f["severity"], SEV_COLOR[f["severity"]])} {e(f["title"])}</li>' for f in items[:25])  # noqa: E731
        diff_section = (f'<h2 id="diff">Changes since baseline</h2><div class="card"><div class="delta {"up" if dl >= 0 else "down"}">{df.score_before} → {df.score_after} '
                        f'<span style="font-size:18px">({dl:+d})</span></div><p class="muted">{len(df.new)} new · {len(df.resolved)} resolved · {len(df.worse)} worse · {len(df.better)} improved · {df.unchanged} unchanged</p>'
                        + (f'<div class="lbl">New findings</div><ul class="diff">{li(df.new, "+", "#ff4d4f")}</ul>' if df.new else "")
                        + (f'<div class="lbl">Resolved</div><ul class="diff">{li(df.resolved, "−", "#3ddc84")}</ul>' if df.resolved else "") + "</div>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="generator" content="{APP_NAME} {VERSION}"><title>{APP_NAME} Security Report — {e(host)}</title><style>{CSS}</style></head><body><div class="wrap">
<header class="top"><svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="#ff7a1a" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.8 20 6v6c0 5-4 8-8 9.5C8 20 4 17 4 12V6z"/></svg>
<div><h1>{APP_NAME}</h1><div class="sub">CREDENTIAL &amp; SECURITY AUDIT REPORT</div></div>
<div class="meta">Analysis: {e(_fmt_ts(d["started"]))}<br>Host: {e(host)}<br>{APP_NAME} {VERSION}</div></header>
<nav><a href="#summary">Executive summary</a>{'<a href="#diff">Changes</a>' if baseline else ''}{'<a href="#mitre">ATT&amp;CK</a>' if ex["techniques"] else ''}<a href="#system">System</a><a href="#modules">Modules</a><a href="#findings">Findings</a><a href="#actions">Priority actions</a><a href="#method">Scoring</a><a href="#other">Other results</a></nav>

<h2 id="summary">Executive summary</h2>
<div class="grid g-summary"><div class="card gauge">{_gauge(sc["score"])}<div class="grade">{e(sc["grade"])}</div></div><div class="card">{summary}</div></div>
<div class="grid g-stats">{stats}</div>
<div class="card"><div class="lbl" style="margin-top:0">Open findings by severity</div>{_sev_bar(counts)}</div>

{diff_section}
<h2 id="system">System information</h2>{_system_section(sysd)}{mitre_section}
<h2 id="modules">Analysis coverage</h2><div class="card"><table><tr><th>Module</th><th>Result</th><th>Results</th><th>Duration</th></tr>{mod_rows}</table></div>

<h2 id="findings">Findings ({n_issues})</h2>{"".join(_finding(f) for f in fails) or '<div class="card ok">No open findings.</div>'}
<h2 id="actions">Priority remediation actions</h2><div class="card">{f'<ol class="actions">{actions}</ol>' if actions else '<span class="ok">Nothing to remediate.</span>'}</div>
<h2 id="method">How the score is calculated</h2><div class="card">{method}</div>
<h2 id="other">Passed checks, informational results and checks not run ({len(others)})</h2>
<details><summary>Show {len(others)} results</summary><div class="card"><table><tr><th>ID</th><th>Check</th><th>Status</th><th>Note</th></tr>{passed_rows}</table></div></details>
<footer>Generated by {APP_NAME} {VERSION} · analysis started {e(_fmt_ts(d["started"]))}, finished {e(_fmt_ts(d["finished"]))} · session {"elevated" if d["elevated"] else "standard rights"}.<br>
Read-only, offline audit: no passwords, hashes, tickets or secrets were extracted. Evidence is redacted and secret values are never stored. Intended for authorized security assessments, laboratories and training.</footer>
</div></body></html>"""

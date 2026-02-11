import io
from urllib.parse import unquote_plus, parse_qs
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from .db import SessionLocal
from .attack_dict import ATTACKS, CODE_MAP

PUBLIC_SITE_URL = "http://localhost:8080"
IST = ZoneInfo("Asia/Kolkata")

GENERIC_PREVENTION = [
    "Rate limiting per IP/session to slow automated attacks.",
    "WAF rules for common SQLi/XSS/traversal attack patterns.",
    "Harden authentication: MFA, progressive lockouts, breached-password checks.",
    "Input validation (allow-lists) and output encoding in all templates.",
    "Least privilege: DB roles, non-root containers, minimal file permissions.",
    "Monitoring and alerting on traffic spikes, repeated 4xx errors, and scanner User-Agents.",
]

app = FastAPI(title="Helios Honeypot Dashboard")
templates = Jinja2Templates(directory="app/templates")


# ---------------- Helpers ----------------

def fmt_ts(ts) -> str:
    if not ts:
        return "-"
    if isinstance(ts, str):
        return ts
    if ts.tzinfo is not None:
        ts = ts.astimezone(IST)
    else:
        ts = ts.replace(tzinfo=timezone.utc).astimezone(IST)
    return ts.strftime("%Y-%m-%d %H:%M:%S IST")


def map_codes_to_buckets(rule_matches):
    """
    rule_matches contains detector codes like ["SQLI", "RECON"] etc.
    We map these codes into our fixed buckets via CODE_MAP.
    """
    buckets = []
    for c in (rule_matches or []):
        b = CODE_MAP.get(c) or c  # allow direct bucket if already stored
        if b and b not in buckets:
            buckets.append(b)
    return buckets


def bucket_display_name(bucket: str) -> str:
    """
    Display proper attack name/title instead of code.
    Supports both styles:
      - ATTACKS[bucket]["name"]  (dashboard attack_dict style)
      - ATTACKS[bucket]["title"] (bait_app style)
    """
    d = ATTACKS.get(bucket, {})
    return d.get("name") or d.get("title") or bucket


def bucket_details(bucket: str) -> dict:
    """
    Normalize details across both attack_dict formats:
      - dashboard old: name/what/how/impact/prevention
      - bait_app: title/what/how_demo/prevention
    """
    d = ATTACKS.get(bucket, {}) or {}
    return {
        "bucket": bucket,
        "name": d.get("name") or d.get("title") or bucket,
        "what": d.get("what", ""),
        "how": d.get("how") or d.get("how_demo") or "",
        "impact": d.get("impact", ""),
        "prevention": d.get("prevention", []),
        "severity": d.get("severity", None),
        "marker": d.get("marker", ""),
    }


def parse_form_body(body_sample: str) -> dict:
    """Parse x-www-form-urlencoded body and URL-decode values."""
    if not body_sample:
        return {}
    if "=" not in body_sample:
        return {}

    out = {}
    parts = body_sample.split("&")
    for p in parts[:50]:
        if "=" in p:
            k, v = p.split("=", 1)
            k = unquote_plus(k.strip())
            v = unquote_plus(v.strip())
            if k:
                out[k] = v
    return out


def build_attacker_action(method: str, path: str, query: str, body_sample: str):
    """
    Human-friendly: what attacker likely did on the website.
    Extracts and URL-decodes the exact input the attacker typed.
    """
    full_url = f"{PUBLIC_SITE_URL}{path}"
    if query:
        full_url += f"?{query}"

    if method.upper() == "GET":
        # Extract query parameters as decoded key=value pairs
        typed = {}
        if query:
            parsed = parse_qs(query, keep_blank_values=True)
            for k, vals in parsed.items():
                typed[k] = vals[0] if len(vals) == 1 else ", ".join(vals)

        # Build a plain-text summary of what was typed
        exact_input = ""
        if typed:
            parts = [f"{k} = {v}" for k, v in typed.items()]
            exact_input = "; ".join(parts)
        else:
            exact_input = f"Visited {path}"

        return {
            "action_type": "Clicked / Visited URL",
            "exact_action": full_url,
            "typed_fields": typed,
            "exact_input": exact_input,
        }

    fields = parse_form_body(body_sample or "")
    redacted = {}
    for k, v in fields.items():
        if k.lower() in ("p", "pass", "password", "pwd"):
            redacted[k] = "********"
        else:
            redacted[k] = v

    # Build a plain-text summary
    if redacted:
        parts = [f"{k} = {v}" for k, v in redacted.items()]
        exact_input = "; ".join(parts)
    else:
        exact_input = body_sample[:200] if body_sample else "(empty body)"

    return {
        "action_type": "Submitted Form / Sent Data",
        "exact_action": full_url,
        "typed_fields": redacted,
        "exact_input": exact_input,
    }


def build_safe_replay_curl(method: str, path: str, query: str, body_sample: str):
    """
    Safe local replay. Shows exactly what request was made.
    """
    url = f"{PUBLIC_SITE_URL}{path}"
    if query:
        url += f"?{query}"

    m = (method or "GET").upper()
    if m == "GET":
        return f'curl -i "{url}"'

    if body_sample:
        safe_body = body_sample.replace('"', '\\"')
        return f'curl -i -X POST "{url}" -H "Content-Type: application/x-www-form-urlencoded" --data "{safe_body}"'

    return f'curl -i -X POST "{url}"'


def attacker_intent_hypothesis(buckets, path: str) -> list[str]:
    """
    Analyst-style hypothesis based on common patterns (not mind-reading).
    """
    intents = []
    for b in (buckets or []):
        if b == "SQLI":
            intents += [
                "Goal: manipulate backend database logic via crafted input.",
                "Likely objective: bypass checks, enumerate data, or extract records."
            ]
        elif b == "XSS":
            intents += [
                "Goal: inject script-like content that could execute in a victim browser.",
                "Likely objective: steal sessions, redirect users, or run malicious code client-side."
            ]
        elif b == "TRAVERSAL":
            intents += [
                "Goal: access server files outside allowed directory using traversal patterns.",
                "Likely objective: read configs (.env), credentials, or source code."
            ]
        elif b == "SSRF":
            intents += [
                "Goal: trick server into fetching internal URLs.",
                "Likely objective: access internal services/metadata or scan internal network."
            ]
        elif b == "CMDI":
            intents += [
                "Goal: inject OS commands into vulnerable execution path.",
                "Likely objective: remote code execution or data theft."
            ]
        elif b == "UPLOAD":
            intents += [
                "Goal: upload a file that could be dangerous or oversized.",
                "Likely objective: webshell/malware drop or resource exhaustion."
            ]
        elif b == "BRUTE_FORCE":
            intents += [
                "Goal: guess credentials using repeated attempts.",
                "Likely objective: account takeover or privilege escalation."
            ]
        elif b == "SCANNER":
            intents += [
                "Goal: reconnaissance (probing common admin/config endpoints).",
                "Likely objective: locate exposed panels or known vulnerable pages."
            ]
        elif b == "DOS":
            intents += [
                "Goal: high-rate requests to reduce availability.",
                "Likely objective: service slowdown or downtime."
            ]
        elif b == "AUTH_BYPASS" or b == "RECON":
            intents += [
                "Goal: reach protected endpoints without authorization.",
                "Likely objective: admin access or sensitive data exposure."
            ]
        else:
            intents.append(f"Suspicious pattern detected on path {path}.")
    if not intents:
        intents.append("No strong category matched. Could be normal browsing or low-confidence probing.")
    return intents


def normalize_event_row(row):
    rule_matches = row.rule_matches or []
    buckets = map_codes_to_buckets(rule_matches)
    headers = row.headers or {}
    matched_evidence = headers.get("_matched_evidence", {})
    sub_attacks_data = headers.get("_sub_attacks", {})

    # Resolve sub-attack details
    sub_details = []
    if sub_attacks_data:
        hits = sub_attacks_data.get("hits", [])
        evidence_map = sub_attacks_data.get("evidence", {})
        
        for sid in hits:
            # Find definition in ATTACKS
            found = None
            for main in ATTACKS.values():
                for sub in main.get("sub_attacks", []):
                    if sub["id"] == sid:
                        found = sub
                        break
                if found:
                    break
            
            if found:
                sub_details.append({
                    "name": found["sub_name"],
                    "description": found["description"],
                    "why": found["why_attacker_uses_it"],
                    "impact": found["impact"],
                    "prevention": found["prevention"],
                    "evidence": evidence_map.get(sid, "-")
                })

    return {
        "id": int(row.id),
        "ts": fmt_ts(row.ts),
        "source_ip": row.source_ip,
        "method": row.method,
        "path": row.path,
        "query": row.query or "",
        "user_agent": row.user_agent or "",
        "severity": int(row.severity or 0),
        "rule_matches": rule_matches,

        # pretty names
        "bucket_names": [bucket_display_name(b) for b in buckets],
        "buckets": buckets,

        # evidence
        "matched_evidence": matched_evidence,
        "sub_attacks": sub_details,
        "headers": headers,
        "body_sample": row.body_sample or "",

        # analysis
        "attacker_action": build_attacker_action(row.method, row.path, row.query or "", row.body_sample or ""),
        "replay_curl": build_safe_replay_curl(row.method, row.path, row.query or "", row.body_sample or ""),
        "intent_hypothesis": attacker_intent_hypothesis(buckets, row.path),
    }


def pdf_wrap_text(c: canvas.Canvas, text_str: str, x: int, y: int, max_width: int, line_height: int):
    words = (text_str or "").split()
    line = ""
    for w in words:
        test = (line + " " + w).strip()
        if c.stringWidth(test, "Helvetica", 10) <= max_width:
            line = test
        else:
            if line:
                c.drawString(x, y, line)
                y -= line_height
            line = w
    if line:
        c.drawString(x, y, line)
        y -= line_height
    return y


# ---------------- Routes ----------------

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    db = SessionLocal()
    try:
        total_events = db.execute(text("SELECT COUNT(*) FROM attack_events")).scalar_one()
        last_24h = db.execute(text("SELECT COUNT(*) FROM attack_events WHERE ts > now() - interval '24 hours'")).scalar_one()
        high_sev = db.execute(text("SELECT COUNT(*) FROM attack_events WHERE severity >= 7")).scalar_one()

        sev_rows = db.execute(text("""
            SELECT severity, COUNT(*) AS cnt
            FROM attack_events
            GROUP BY severity
            ORDER BY severity
        """)).all()

        top_ips = db.execute(text("""
            SELECT source_ip, COUNT(*) AS cnt, MAX(ts) AS last_ts
            FROM attack_events
            GROUP BY source_ip
            ORDER BY cnt DESC
            LIMIT 10
        """)).all()

        timeline_rows = db.execute(text("""
            SELECT date_trunc('hour', ts) AS hr, COUNT(*) AS cnt
            FROM attack_events
            WHERE ts > now() - interval '24 hours'
            GROUP BY hr
            ORDER BY hr
        """)).all()

        recent_rows = db.execute(text("""
            SELECT id, ts, source_ip, method, path, severity, rule_matches, headers
            FROM attack_events
            ORDER BY id DESC
            LIMIT 20
        """)).all()

        # counts by detector code -> mapped to fixed buckets
        code_counts = db.execute(text("""
            SELECT code, COUNT(*) AS cnt
            FROM (
                SELECT jsonb_array_elements_text(rule_matches::jsonb) AS code
                FROM attack_events
                WHERE rule_matches IS NOT NULL
            ) t
            GROUP BY code
            ORDER BY cnt DESC
        """)).all()

    finally:
        db.close()

    # bucket counts in fixed categories
    bucket_counter = {k: 0 for k in ATTACKS.keys()}
    for r in code_counts:
        code = str(r.code)
        bucket = CODE_MAP.get(code) or code
        if bucket in bucket_counter:
            bucket_counter[bucket] += int(r.cnt)

    bucket_labels = [bucket_display_name(k) for k in ATTACKS.keys()]
    bucket_values = [int(bucket_counter.get(k, 0)) for k in ATTACKS.keys()]

    timeline_labels = [(r.hr.astimezone(IST) if r.hr.tzinfo else r.hr.replace(tzinfo=timezone.utc).astimezone(IST)).strftime("%Y-%m-%d %H:%M") for r in timeline_rows]
    timeline_values = [int(r.cnt) for r in timeline_rows]

    recent = []
    for r in recent_rows:
        buckets = map_codes_to_buckets(r.rule_matches or [])
        pretty = [bucket_display_name(b) for b in buckets]

        # Resolve sub-attack names for pills
        sub_details = []
        headers = r.headers or {}
        sub_attacks_data = headers.get("_sub_attacks", {})
        if sub_attacks_data:
            sa_hits = sub_attacks_data.get("hits", [])
            sa_evidence = sub_attacks_data.get("evidence", {})
            for sid in sa_hits:
                found = None
                for main in ATTACKS.values():
                    for sub in main.get("sub_attacks", []):
                        if sub["id"] == sid:
                            found = sub
                            break
                    if found:
                        break
                if found:
                    sub_details.append({
                        "name": found["sub_name"],
                        "evidence": sa_evidence.get(sid, "-"),
                    })

        recent.append({
            "id": int(r.id),
            "ts": fmt_ts(r.ts),
            "source_ip": r.source_ip,
            "path": r.path,
            "severity": int(r.severity or 0),
            "rule_matches": r.rule_matches or [],
            "bucket_names": pretty,
            "sub_attacks": sub_details,
        })

    return templates.TemplateResponse("index.html", {
        "request": request,
        "total_events": int(total_events),
        "last_24h": int(last_24h),
        "high_sev": int(high_sev),

        "bucket_labels": bucket_labels,
        "bucket_values": bucket_values,

        "sev_labels": [int(r.severity) for r in sev_rows],
        "sev_values": [int(r.cnt) for r in sev_rows],

        "timeline_labels": timeline_labels,
        "timeline_values": timeline_values,

        "top_ips": [{"source_ip": r.source_ip, "cnt": int(r.cnt), "last_ts": fmt_ts(r.last_ts)} for r in top_ips],
        "recent": recent,

        "full_report_url": "/analysis-report.pdf",
    })


@app.get("/events", response_class=HTMLResponse)
def events(request: Request, q: str = ""):
    db = SessionLocal()
    try:
        if q.strip():
            like = f"%{q.strip()}%"
            rows = db.execute(text("""
                SELECT id, ts, source_ip, method, path, severity, rule_matches, headers
                FROM attack_events
                WHERE source_ip ILIKE :like OR path ILIKE :like OR user_agent ILIKE :like
                ORDER BY id DESC
                LIMIT 200
            """), {"like": like}).all()
        else:
            rows = db.execute(text("""
                SELECT id, ts, source_ip, method, path, severity, rule_matches, headers
                FROM attack_events
                ORDER BY id DESC
                LIMIT 200
            """)).all()
    finally:
        db.close()

    clean = []
    for r in rows:
        buckets = map_codes_to_buckets(r.rule_matches or [])
        pretty = [bucket_display_name(b) for b in buckets]

        # Resolve sub-attack names for pills
        sub_details = []
        headers = r.headers or {}
        sub_attacks_data = headers.get("_sub_attacks", {})
        if sub_attacks_data:
            hits = sub_attacks_data.get("hits", [])
            evidence_map = sub_attacks_data.get("evidence", {})
            for sid in hits:
                found = None
                for main in ATTACKS.values():
                    for sub in main.get("sub_attacks", []):
                        if sub["id"] == sid:
                            found = sub
                            break
                    if found:
                        break
                if found:
                    sub_details.append({
                        "name": found["sub_name"],
                        "evidence": evidence_map.get(sid, "-"),
                    })

        clean.append({
            "id": int(r.id),
            "ts": fmt_ts(r.ts),
            "source_ip": r.source_ip,
            "method": r.method,
            "path": r.path,
            "severity": int(r.severity or 0),
            "rule_matches": r.rule_matches or [],
            "bucket_names": pretty,
            "sub_attacks": sub_details,
        })

    return templates.TemplateResponse("events.html", {
        "request": request,
        "rows": clean,
        "q": q,
    })


@app.get("/event/{event_id}", response_class=HTMLResponse)
def event_detail(request: Request, event_id: int):
    db = SessionLocal()
    try:
        row = db.execute(text("""
            SELECT id, ts, source_ip, method, path, query, user_agent, headers, body_sample, rule_matches, severity, session_key
            FROM attack_events
            WHERE id = :id
        """), {"id": event_id}).first()
    finally:
        db.close()

    if not row:
        return RedirectResponse("/events", status_code=303)

    e = normalize_event_row(row)

    buckets = e["buckets"]
    pretty_details = [bucket_details(b) for b in buckets]

    e_for_template = {
        "id": e["id"],
        "ts": e["ts"],
        "source_ip": e["source_ip"],
        "method": e["method"],
        "path": e["path"],
        "query": e["query"],
        "user_agent": e["user_agent"],
        "severity": e["severity"],
        "rule_matches": e["rule_matches"],
        "bucket_names": e["bucket_names"],
        "matched_evidence": e["matched_evidence"],
        "sub_attacks": e["sub_attacks"],

        "body_sample": e["body_sample"],

        "attacker_action": e["attacker_action"],
        "replay_curl": e["replay_curl"],
        "intent_hypothesis": e["intent_hypothesis"],
    }

    return templates.TemplateResponse("event.html", {
        "request": request,
        "e": e_for_template,
        "details": pretty_details,
        "buckets": buckets,
        "generic_prevention": GENERIC_PREVENTION,
    })


@app.get("/event/{event_id}/report.pdf")
def event_pdf(event_id: int):
    db = SessionLocal()
    try:
        row = db.execute(text("""
            SELECT id, ts, source_ip, method, path, query, user_agent, headers, body_sample, rule_matches, severity, session_key
            FROM attack_events
            WHERE id = :id
        """), {"id": event_id}).first()
    finally:
        db.close()

    if not row:
        return Response("Not found", status_code=404)

    e = normalize_event_row(row)
    details = [bucket_details(b) for b in e["buckets"]]

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    x = 50
    y = h - 60
    maxw = int(w - 2 * x)

    c.setFont("Helvetica-Bold", 16)
    c.drawString(x, y, "Helios Honeypot - Incident Analysis Report")
    y -= 22

    c.setFont("Helvetica", 10)
    c.drawString(x, y, f"Generated: {datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S IST')}")
    y -= 18

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Event Summary")
    y -= 14
    c.setFont("Helvetica", 10)
    c.drawString(x, y, f"Event ID: {e['id']}    Timestamp: {e['ts']}")
    y -= 14
    c.drawString(x, y, f"Source IP: {e['source_ip']}    Severity: {e['severity']}/10")
    y -= 14
    c.drawString(x, y, f"Request: {e['method']} {e['path']}?{e['query']}")
    y -= 18

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Exact Input (what was typed)")
    y -= 14
    c.setFont("Helvetica", 10)
    y = pdf_wrap_text(c, e["attacker_action"]["exact_input"], x, y, maxw, 12)
    if e["attacker_action"]["typed_fields"]:
        for k, v in e["attacker_action"]["typed_fields"].items():
            y = pdf_wrap_text(c, f"  {k}: {v}", x + 12, y, maxw - 12, 12)
    y -= 10

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Attacker Action")
    y -= 14
    c.setFont("Helvetica", 10)
    y = pdf_wrap_text(c, f"{e['attacker_action']['action_type']}: {e['attacker_action']['exact_action']}", x, y, maxw, 12)
    y -= 10

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Exact Command (Safe Local Replay)")
    y -= 14
    c.setFont("Helvetica", 10)
    y = pdf_wrap_text(c, e["replay_curl"], x, y, maxw, 12)
    y -= 10

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Attacker Intent (Analyst Hypothesis)")
    y -= 14
    c.setFont("Helvetica", 10)
    for line in e["intent_hypothesis"]:
        y = pdf_wrap_text(c, f"- {line}", x, y, maxw, 12)
    y -= 12

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Detected Attack Types (Proper Names)")
    y -= 14
    c.setFont("Helvetica", 10)
    if e["bucket_names"]:
        for name in e["bucket_names"]:
            y = pdf_wrap_text(c, f"- {name}", x, y, maxw, 12)
    else:
        y = pdf_wrap_text(c, "- None / low confidence", x, y, maxw, 12)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Trigger Details (what matched)")
    y -= 14
    if not e["rule_matches"]:
        c.setFont("Helvetica", 10)
        c.drawString(x, y, "No specific pattern matched.")
        y -= 12
    else:
        c.setFont("Helvetica", 10)
        for code, ev_text in e["matched_evidence"].items():
            y = pdf_wrap_text(c, f"- {code}: {ev_text}", x, y, maxw, 12)
    y -= 10

    # Sub-Attacks Section
    if e["sub_attacks"]:
        c.setFont("Helvetica-Bold", 12)
        c.drawString(x, y, "Sub-Attack Breakdown")
        y -= 14
        for sub in e["sub_attacks"]:
            c.setFont("Helvetica-Bold", 10)
            c.drawString(x, y, f"- {sub['name']}")
            y -= 12
            c.setFont("Helvetica", 10)
            y = pdf_wrap_text(c, f"  Evidence: {sub['evidence']}", x + 12, y, maxw - 12, 12)
            y = pdf_wrap_text(c, f"  Description: {sub['description']}", x + 12, y, maxw - 12, 12)
            y = pdf_wrap_text(c, f"  Intent: {sub['why']}", x + 12, y, maxw - 12, 12)
            y = pdf_wrap_text(c, f"  Impact: {sub['impact']}", x + 12, y, maxw - 12, 12)
            y = pdf_wrap_text(c, "  Prevention:", x + 12, y, maxw - 12, 12)
            for p in sub["prevention"]:
                y = pdf_wrap_text(c, f"    * {p}", x + 24, y, maxw - 24, 12)
            y -= 6
    y -= 4

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Detailed Analysis + Preventive Measures")
    y -= 16

    for d in details:
        c.setFont("Helvetica-Bold", 11)
        c.drawString(x, y, d["name"])
        y -= 14
        c.setFont("Helvetica", 10)
        if d["what"]:
            y = pdf_wrap_text(c, "What: " + d["what"], x, y, maxw, 12)
        if d["how"]:
            y = pdf_wrap_text(c, "How it was attempted: " + d["how"], x, y, maxw, 12)
        if d["impact"]:
            y = pdf_wrap_text(c, "Impact: " + d["impact"], x, y, maxw, 12)

        y -= 6
        c.setFont("Helvetica-Bold", 10)
        c.drawString(x, y, "Preventive measures:")
        y -= 12
        c.setFont("Helvetica", 10)
        for p in d["prevention"]:
            y = pdf_wrap_text(c, f"- {p}", x + 12, y, maxw - 12, 12)

        # include marker/demo
        if d.get("marker"):
            y -= 4
            y = pdf_wrap_text(c, f"Demo marker (safe): {d['marker']}", x + 12, y, maxw - 12, 12)

        y -= 10
        if y < 120:
            c.showPage()
            y = h - 60

    if not details:
        c.setFont("Helvetica-Bold", 11)
        c.drawString(x, y, "Baseline / Generic Prevention (no specific category matched)")
        y -= 14
        c.setFont("Helvetica", 10)
        for gp in GENERIC_PREVENTION:
            y = pdf_wrap_text(c, f"- {gp}", x + 12, y, maxw - 12, 12)
        y -= 10

    if y < 220:
        c.showPage()
        y = h - 60

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Request Evidence (samples)")
    y -= 14
    c.setFont("Helvetica", 10)
    y = pdf_wrap_text(c, f"User-Agent: {e['user_agent']}", x, y, maxw, 12)
    y = pdf_wrap_text(c, f"Body sample: {e['body_sample']}", x, y, maxw, 12)

    c.save()
    pdf = buf.getvalue()

    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=helios_event_{event_id}.pdf"}
    )


@app.get("/analysis-report.pdf")
def full_analysis_report_pdf():
    """
    FULL Analysis report for ALL logs till now.
    (Teacher-friendly: shows that honeypot is real + captures behavior + analysis + prevention.)
    """
    db = SessionLocal()
    try:
        rows = db.execute(text("""
            SELECT id, ts, source_ip, method, path, query, user_agent, headers, body_sample, rule_matches, severity, session_key
            FROM attack_events
            ORDER BY id ASC
        """)).all()
    finally:
        db.close()

    events = [normalize_event_row(r) for r in rows]

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4
    x = 50
    y = h - 60
    maxw = int(w - 2 * x)

    c.setFont("Helvetica-Bold", 16)
    c.drawString(x, y, "Helios Honeypot - Full Analysis Report (All Logs)")
    y -= 22

    c.setFont("Helvetica", 10)
    c.drawString(x, y, f"Generated: {datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S IST')}")
    y -= 14
    c.drawString(x, y, f"Total events captured: {len(events)}")
    y -= 18

    c.setFont("Helvetica-Bold", 12)
    c.drawString(x, y, "Overview")
    y -= 16
    c.setFont("Helvetica", 10)
    y = pdf_wrap_text(
        c,
        "This report contains all captured honeypot events from the Helios Audio website. "
        "Each event includes: attacker action (clicked/typed), safe replay command, detected attack category, "
        "analyst hypothesis of intent, and preventive measures.",
        x, y, maxw, 12
    )
    y -= 12

    for e in events:
        if y < 160:
            c.showPage()
            y = h - 60

        c.setFont("Helvetica-Bold", 12)
        c.drawString(x, y, f"Event #{e['id']}  |  {e['ts']}  |  IP: {e['source_ip']}  |  Sev: {e['severity']}/10")
        y -= 14

        c.setFont("Helvetica", 10)
        y = pdf_wrap_text(c, f"Request: {e['method']} {e['path']}?{e['query']}", x, y, maxw, 12)

        # exact input (decoded)
        c.setFont("Helvetica-Bold", 10)
        c.drawString(x, y, "Exact input:")
        c.setFont("Helvetica", 10)
        y = pdf_wrap_text(c, f"  {e['attacker_action']['exact_input']}", x + 72, y, maxw - 72, 12)

        # action
        c.setFont("Helvetica-Bold", 10)
        c.drawString(x, y, "Action:")
        c.setFont("Helvetica", 10)
        y = pdf_wrap_text(c, f"  {e['attacker_action']['action_type']} — {e['attacker_action']['exact_action']}", x + 45, y, maxw - 45, 12)
        if e["attacker_action"]["typed_fields"]:
            c.setFont("Helvetica-Bold", 10)
            c.drawString(x, y, "Fields:")
            y -= 12
            c.setFont("Helvetica", 10)
            for k, v in e["attacker_action"]["typed_fields"].items():
                y = pdf_wrap_text(c, f"- {k}: {v}", x + 12, y, maxw - 12, 12)

        # detected
        c.setFont("Helvetica-Bold", 10)
        c.drawString(x, y, "Detected:")
        c.setFont("Helvetica", 10)
        y = pdf_wrap_text(c, f"  " + (", ".join(e["bucket_names"]) if e["bucket_names"] else "None / Low confidence"), x + 60, y, maxw - 60, 12)

        # trigger details
        if e["matched_evidence"]:
            c.setFont("Helvetica-Bold", 10)
            c.drawString(x, y, "Trigger details:")
            y -= 12
            c.setFont("Helvetica", 10)
            for code, ev_text in e["matched_evidence"].items():
                y = pdf_wrap_text(c, f"- {code}: {ev_text}", x + 12, y, maxw - 12, 12)

        # intent
        c.setFont("Helvetica-Bold", 10)
        c.drawString(x, y, "Intent hypothesis:")
        y -= 12
        c.setFont("Helvetica", 10)
        for line in e["intent_hypothesis"]:
            y = pdf_wrap_text(c, f"- {line}", x + 12, y, maxw - 12, 12)

        # command
        c.setFont("Helvetica-Bold", 10)
        c.drawString(x, y, "Safe replay command:")
        y -= 12
        c.setFont("Helvetica", 10)
        y = pdf_wrap_text(c, e["replay_curl"], x + 12, y, maxw - 12, 12)

        # sub-attacks highlight
        if e["sub_attacks"]:
            c.setFont("Helvetica-Bold", 10)
            c.drawString(x, y, "Sub-Attacks Detected:")
            y -= 12
            c.setFont("Helvetica", 10)
            for sub in e["sub_attacks"]:
                if y < 140:
                    c.showPage()
                    y = h - 60
                c.setFont("Helvetica-Bold", 10)
                y = pdf_wrap_text(c, f"• {sub['name']}", x + 12, y, maxw - 12, 12)
                c.setFont("Helvetica", 10)
                y = pdf_wrap_text(c, f"  Evidence: {sub['evidence']}", x + 20, y, maxw - 20, 12)
                y = pdf_wrap_text(c, f"  Description: {sub['description']}", x + 20, y, maxw - 20, 12)
                y = pdf_wrap_text(c, f"  Why attacker uses it: {sub['why']}", x + 20, y, maxw - 20, 12)
                y = pdf_wrap_text(c, f"  Impact: {sub['impact']}", x + 20, y, maxw - 20, 12)
                y = pdf_wrap_text(c, "  Prevention:", x + 20, y, maxw - 20, 12)
                for p in sub["prevention"]:
                    y = pdf_wrap_text(c, f"    - {p}", x + 28, y, maxw - 28, 12)
                y -= 4

        # prevention highlights
        if e["buckets"]:
            d = bucket_details(e["buckets"][0])
            c.setFont("Helvetica-Bold", 10)
            c.drawString(x, y, f"Prevention highlights ({d['name']}):")
            y -= 12
            c.setFont("Helvetica", 10)
            for p in d["prevention"][:6]:
                y = pdf_wrap_text(c, f"- {p}", x + 12, y, maxw - 12, 12)
        else:
            c.setFont("Helvetica-Bold", 10)
            c.drawString(x, y, "Prevention highlights (generic baseline):")
            y -= 12
            c.setFont("Helvetica", 10)
            for p in GENERIC_PREVENTION:
                y = pdf_wrap_text(c, f"- {p}", x + 12, y, maxw - 12, 12)

        y -= 10
        c.setStrokeColorRGB(0.2, 0.2, 0.2)
        c.line(x, y, w - x, y)
        y -= 14

    c.save()
    return Response(
        content=buf.getvalue(),
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=helios_full_analysis_report.pdf"}
    )


@app.post("/clear-logs")
def clear_logs():
    """Delete all events and reset ID sequence to 1."""
    db = SessionLocal()
    try:
        db.execute(text("TRUNCATE attack_events RESTART IDENTITY"))
        db.commit()
    finally:
        db.close()
    return RedirectResponse("/", status_code=303)

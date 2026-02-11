# Architecture

## System Overview

Helios Honeypot consists of three services connected via Docker Compose:

```
                     ┌────────────────────────────────────┐
                     │           Docker Network           │
                     │                                    │
┌──────────┐    HTTP │  ┌──────────┐     SQL  ┌────────┐  │
│ Attacker │────────▶│  │ bait_app │─────────▶│   DB   │  │
│ Browser  │         │  │  :8080   │          │ :5432  │  │
└──────────┘         │  └──────────┘          └───┬────┘  │
                     │                            │       │
                     │                     ┌──────▼─────┐ │
┌──────────┐    HTTP │                     │ dashboard  │ │
│ Analyst  │────────▶│                     │   :8001    │ │
│ Browser  │         │                     └────────────┘ │
└──────────┘         └────────────────────────────────────┘
```

### bait_app (Port 8080)

The honeypot website, themed as "Helios Audio" — a fictional consumer electronics brand. It exposes:

- Product pages, pricing, search, contact, support ticket with file upload
- Login and admin pages (credentials are not validated)
- Help/docs, API endpoint stubs

**Middleware**: Every HTTP request passes through `capture()` middleware. The middleware:
1. Reads the full request body (re-injects it for downstream handlers)
2. Calls `analyze_request()` from the detection engine
3. Logs the event to PostgreSQL if any attack codes are detected or the path is interesting

### dashboard (Port 8001)

A read-only analytics interface. Routes:

| Route                         | Description                          |
|-------------------------------|--------------------------------------|
| `/`                           | Overview: KPIs, charts, recent events |
| `/events`                     | Searchable event list                |
| `/event/{id}`                 | Event detail with forensic analysis  |
| `/event/{id}/report.pdf`      | Per-event PDF report                 |
| `/analysis-report.pdf`        | Full analysis PDF (all events)       |

### PostgreSQL (Port 5432)

Single table: `attack_events`.

---

## Event Schema

| Column        | Type                  | Description                                    |
|---------------|-----------------------|------------------------------------------------|
| `id`          | Integer (PK)          | Auto-increment event ID                        |
| `ts`          | DateTime              | Timestamp of the request                       |
| `source_ip`   | String                | Client IP address                              |
| `method`      | String                | HTTP method (GET, POST, etc.)                  |
| `path`        | String                | Request path                                   |
| `query`       | String                | Query string (if any)                          |
| `user_agent`  | String                | User-Agent header                              |
| `headers`     | JSON                  | Full request headers + `_matched_evidence`     |
| `body_sample` | Text                  | First 2000 chars of request body               |
| `rule_matches`| JSON (string array)   | Detected attack codes, e.g. `["SQLI", "XSS"]` |
| `severity`    | Integer               | Max severity across matched categories (0–10)  |
| `session_key` | String                | SHA-256 hash of IP + User-Agent                |

---

## Detection Pipeline

The detection engine (`detector.py`) runs 5 layers in order:

### Layer 1 — Safe Demo Markers

Searches for hardcoded test strings (e.g., `SQLI_TEST`, `XSS_TEST`) in the full request blob. These allow safe demonstration without real attack payloads.

### Layer 2 — Reconnaissance Paths

Matches the request path against a list of known sensitive paths (`/admin`, `/.env`, `/.git`, `/wp-login.php`, `/actuator`, `/phpinfo.php`, etc.).

### Layer 3 — Scanner User-Agent Detection

Checks the User-Agent header against 30+ known scanner signatures (`sqlmap`, `nikto`, `nmap`, `burp`, `gobuster`, etc.) plus the safe `SCANNER_TEST` marker.

### Layer 4 — Pattern-Based Detection

Searches the combined request blob (method + path + query + UA + body) for attack patterns:

| Category    | Patterns                                                   |
|-------------|-----------------------------------------------------------|
| SQLI        | 25+ patterns: `UNION SELECT`, `' OR 1=1`, `SLEEP(`, etc. |
| XSS         | 35+ patterns: `<script>`, `onerror=`, `javascript:`, etc.|
| CMDI        | 30+ patterns: `; whoami`, `$(cat`, `powershell`, etc.     |
| TRAVERSAL   | `../`, `..\\`, `%2e%2e`, `..%2f`, `..%5c`                |
| SSRF        | Loopback IPs, private ranges, cloud metadata endpoints    |
| UPLOAD      | 30+ suspicious file extensions in multipart bodies        |

### Layer 5 — Behavior-Based Detection

Per-session sliding-window counters:

| Category     | Window | Threshold | Trigger                           |
|-------------|--------|-----------|-----------------------------------|
| DOS         | 10s    | 40        | 40+ requests from same session    |
| BRUTE_FORCE | 120s   | 15        | 15+ POST /account/login attempts  |

---

## Attack Code Resolution

```
detector codes     CODE_MAP          ATTACKS dict       Dashboard UI
─────────────  ──────────────────  ──────────────────  ──────────────
"SQLI"       → CODE_MAP["SQLI"]  → ATTACKS["SQLI"]   → "SQL Injection"
"recon"      → CODE_MAP["recon"] → ATTACKS["RECON"]   → "Reconnaissance / Scanning"
"XSS"        → CODE_MAP["XSS"]  → ATTACKS["XSS"]    → "Cross-Site Scripting (XSS)"
```

The dashboard's `CODE_MAP` normalizes detector output codes into fixed bucket keys. Each bucket maps to the `ATTACKS` dictionary which provides the display name, description, impact, prevention strategies, and severity level.

---

## Severity Scoring

Each attack category has a fixed severity (0–10) defined in `attack_dict.py`:

| Category      | Severity |
|---------------|----------|
| SQLI          | 9        |
| XSS           | 7        |
| TRAVERSAL     | 8        |
| SSRF          | 8        |
| CMDI          | 10       |
| UPLOAD        | 9        |
| BRUTE_FORCE   | 6        |
| DOS           | 7        |
| SCANNER       | 4        |
| RECON         | 3        |

When multiple categories are detected for a single event, the **maximum** severity is used.

---

## Evidence Tracking

Starting from the enhanced detection engine, each detection records the exact trigger:

- Pattern-based: `"SQL injection pattern: ' OR 1=1"`
- Marker-based: `"Demo marker 'SQLI_TEST' found in request"`
- Behavior-based: `"42 requests in 10s window (threshold: 40)"`
- Path-based: `"Probed sensitive path: /.env"`
- Scanner: `"Known scanner signature: SQLMAP"`

Evidence is stored in the `headers` JSON column under `_matched_evidence` and displayed in both the dashboard UI and PDF reports.

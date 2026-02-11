import hashlib
import time
from typing import List, Tuple, Dict
from urllib.parse import unquote_plus
from .attack_dict import ATTACKS

# In-memory behavior tracking (per-session request/login counters).
# For production, use Redis or a persistent store.

_REQUEST_TIMES: Dict[str, List[float]] = {}
_LOGIN_ATTEMPTS: Dict[str, List[float]] = {}

DOS_WINDOW_SECONDS = 10
DOS_THRESHOLD = 40          # 40 requests in 10 seconds -> DOS-like

BRUTE_WINDOW_SECONDS = 120  # 2 minutes
BRUTE_THRESHOLD = 15        # 15 login attempts in 2 min -> brute force


def _trim_times(times: List[float], window_seconds: int, now: float) -> List[float]:
    cutoff = now - window_seconds
    return [t for t in times if t >= cutoff]


def session_key(ip: str, user_agent: str) -> str:
    raw = f"{ip}|{user_agent}".encode()
    return hashlib.sha256(raw).hexdigest()[:24]


def marker_hits(text_blob: str) -> Tuple[List[str], Dict[str, str]]:
    """
    Looks for the safe demo markers (SQLI_TEST, XSS_TEST, etc.)
    Returns (codes, evidence) where evidence maps code -> description.
    """
    hits: List[str] = []
    evidence: Dict[str, str] = {}
    upper = (text_blob or "").upper()

    for code, meta in ATTACKS.items():
        marker = meta.get("marker", "")
        if marker and marker.upper() in upper:
            hits.append(code)
            evidence[code] = f"Demo marker '{marker}' found in request"

    # de-dup
    out = []
    for c in hits:
        if c not in out:
            out.append(c)
    return out, evidence


def compute_severity(codes: List[str]) -> int:
    if not codes:
        return 0
    return max(ATTACKS[c]["severity"] for c in codes if c in ATTACKS)


# ---------- Real-world pattern lists ----------

_SQLI_PATTERNS = [
    # Classic injection fragments
    " UNION ", " UNION(", "UNION SELECT", "UNION ALL SELECT",
    " OR 1=1", "' OR '", "' OR 1", "'=''", "1=1", "1' OR '",
    "' --", "';--", "';", "DROP TABLE", "DROP DATABASE",
    "INSERT INTO", "UPDATE SET", "DELETE FROM",
    # Blind / time-based
    "WAITFOR DELAY", "SLEEP(", "BENCHMARK(", "PG_SLEEP(",
    # Functions / enum
    "INFORMATION_SCHEMA", "LOAD_FILE(", "INTO OUTFILE", "INTO DUMPFILE",
    "EXTRACTVALUE(", "UPDATEXML(", "GROUP_CONCAT(",
    # Stacked queries
    "'; EXEC", "); EXEC",
    # SQLi comment tricks
    "/**/", "/*!50000",
    # HAVING / ORDER BY injection
    "' HAVING", "' ORDER BY", "' GROUP BY",
]

_XSS_PATTERNS = [
    # Tags
    "<SCRIPT", "</SCRIPT", "<IMG", "<SVG", "<IFRAME", "<BODY",
    "<OBJECT", "<EMBED", "<LINK", "<META", "<FORM", "<INPUT",
    "<MARQUEE", "<DETAILS", "<VIDEO", "<AUDIO", "<SOURCE",
    # Event handlers
    "ONERROR=", "ONLOAD=", "ONFOCUS=", "ONMOUSEOVER=", "ONCLICK=",
    "ONMOUSEOUT=", "ONSUBMIT=", "ONCHANGE=", "ONINPUT=",
    # JS via URL / expression
    "JAVASCRIPT:", "VBSCRIPT:", "DATA:TEXT/HTML",
    # JS functions
    "ALERT(", "CONFIRM(", "PROMPT(",
    "DOCUMENT.COOKIE", "DOCUMENT.DOMAIN", "DOCUMENT.WRITE",
    "EVAL(", "SETTIMEOUT(", "SETINTERVAL(",
    "WINDOW.LOCATION", ".INNERHTML",
    # Encoding tricks
    "&#", "%3CSCRIPT", "%3CSVG",
]

_CMDI_PATTERNS = [
    # Shell metacharacters with actual commands
    "; WHOAMI", "; ID", "; CAT ", "; LS", "; PWD", "; UNAME",
    "; CURL ", "; WGET ", "; NC ", "; NCAT ",
    "; PING ", "; NSLOOKUP", "; DIG ",
    "; RM ", "; CHMOD ", "; CHOWN ",
    "&& WHOAMI", "&& ID", "&& CAT ", "&& LS", "&& CURL ",
    "| WHOAMI", "| ID", "| CAT ", "| LS", "| BASE64",
    "|| WHOAMI", "|| ID",
    # Backtick / subshell
    "`WHOAMI`", "`ID`", "`CAT ", "$(WHOAMI)", "$(ID)", "$(CAT ",
    # PowerShell
    "POWERSHELL", "INVOKE-EXPRESSION", "IEX(", "INVOKE-WEBREQUEST",
    # Common payloads
    "/ETC/PASSWD", "/ETC/SHADOW", "CMD.EXE", "CMD /C",
    "/BIN/SH", "/BIN/BASH",
]

_SSRF_TARGETS = [
    # Loopback
    "127.0.0.1", "0.0.0.0", "[::1]", "[::]" ,
    # Decimal / hex / octal loopback
    "2130706433", "0x7f000001", "017700000001",
    # Localhost variations
    "LOCALHOST",
    # Cloud metadata endpoints
    "169.254.169.254", "METADATA.GOOGLE", "100.100.100.200",
    # Private ranges (prefix match)
    "10.", "192.168.",
    # Internal DNS
    ".INTERNAL", ".LOCAL",
]

# Private range prefixes for 172.16-31.x.x
_SSRF_172_PREFIXES = [f"172.{i}." for i in range(16, 32)]

_SUSPICIOUS_EXTENSIONS = [
    ".PHP", ".PHP3", ".PHP5", ".PHTML", ".PHAR",
    ".JSP", ".JSPX", ".ASP", ".ASPX", ".ASCX",
    ".EXE", ".BAT", ".CMD", ".PS1", ".VBS", ".WSF",
    ".SH", ".BASH", ".CSH", ".PY", ".PL", ".RB",
    ".WAR", ".JAR", ".DLL", ".SO",
    ".HTM", ".HTML", ".SVG",  # webshell disguises
    ".HTACCESS", ".HTPASSWD",
]

_SCANNER_USER_AGENTS = [
    "NIKTO", "SQLMAP", "NMAP", "MASSCAN", "ZGRAB",
    "DIRBUSTER", "GOBUSTER", "FEROXBUSTER", "FFUF",
    "WFUZZ", "BURP", "BURPSUITE", "ACUNETIX",
    "NESSUS", "OPENVAS", "QUALYS", "ARACHNI",
    "W3AF", "SKIPFISH", "WAPITI", "WHATWEB",
    "NUCLEI", "HTTPX", "JAELES", "XRAY",
    "PYTHON-URLLIB", "PYTHON-REQUESTS",
    "CURL/", "WGET/", "LIBWWW", "LWPPERL",
    "SCRAPY", "MECHANIZE", "PHANTOMJS", "HEADLESSCHROME",
    "GOBUSTER", "DIRB",
]

_RECON_PATHS = (
    "/admin", "/.env", "/wp-login.php", "/phpmyadmin",
    # Config / secrets
    "/.git", "/.git/config", "/.svn", "/.DS_Store",
    "/.htaccess", "/.htpasswd", "/web.config",
    "/config.php", "/config.yml", "/config.json",
    "/credentials", "/.aws", "/.ssh",
    # Framework endpoints
    "/wp-admin", "/wp-config.php", "/wp-content",
    "/administrator", "/joomla",
    "/actuator", "/actuator/health", "/actuator/env",
    "/debug", "/console", "/phpinfo.php",
    "/server-status", "/server-info",
    # API / docs
    "/swagger", "/swagger-ui", "/api-docs", "/graphql",
    "/elmah.axd", "/trace.axd",
    # Backup / database
    "/backup", "/dump.sql", "/database.sql", "/db.sql",
    # Shells
    "/shell", "/cmd", "/c99.php", "/r57.php",
)


def _safe_pattern_checks(method: str, path: str, query: str, body: str, user_agent: str) -> Tuple[List[str], Dict[str, str]]:
    """
    Pattern checks that DO NOT exploit anything.
    They simply detect common strings attackers try.
    Enhanced with comprehensive real-world patterns.
    Returns (codes, evidence).
    """
    raw_blob = f"{method} {path}?{query}\nUA:{user_agent}\n{body}"
    blob = unquote_plus(raw_blob)
    upper = blob.upper()

    # SSRF checks exclude User-Agent to avoid false positives (e.g. 'Windows NT 10.0')
    ssrf_blob = unquote_plus(f"{method} {path}?{query}\n{body}")
    ssrf_upper = ssrf_blob.upper()

    codes: List[str] = []
    evidence: Dict[str, str] = {}

    # --- Directory traversal ---
    for pat in ["../", "..\\"]:
        if pat in blob:
            codes.append("TRAVERSAL")
            evidence["TRAVERSAL"] = f"Path traversal pattern: {pat}"
            break
    if "TRAVERSAL" not in codes:
        for pat in ["%2E%2E", "..%2F", "..%5C"]:
            if pat in upper:
                codes.append("TRAVERSAL")
                evidence["TRAVERSAL"] = f"Encoded traversal pattern: {pat}"
                break

    # --- SQL Injection ---
    for pat in _SQLI_PATTERNS:
        if pat in upper:
            codes.append("SQLI")
            evidence["SQLI"] = f"SQL injection pattern: {pat}"
            break

    # --- XSS ---
    for pat in _XSS_PATTERNS:
        if pat in upper:
            codes.append("XSS")
            evidence["XSS"] = f"XSS pattern: {pat}"
            break

    # --- Command Injection ---
    for pat in _CMDI_PATTERNS:
        if pat in upper:
            codes.append("CMDI")
            evidence["CMDI"] = f"Command injection pattern: {pat}"
            break

    # --- SSRF (check against ssrf_blob to exclude UA) ---
    ssrf_pat = ""
    for target in _SSRF_TARGETS:
        if target in ssrf_upper or target in ssrf_blob:
            ssrf_pat = target
            break
    if not ssrf_pat:
        for prefix in _SSRF_172_PREFIXES:
            if prefix in ssrf_blob:
                ssrf_pat = prefix
                break
    if ssrf_pat:
        codes.append("SSRF")
        evidence["SSRF"] = f"SSRF target detected: {ssrf_pat}"

    # --- Malicious upload ---
    if "CONTENT-DISPOSITION" in upper or "FILENAME=" in upper:
        for ext in _SUSPICIOUS_EXTENSIONS:
            if ext in upper:
                codes.append("UPLOAD")
                evidence["UPLOAD"] = f"Suspicious file extension: {ext}"
                break

    # de-dup preserving order
    out: List[str] = []
    for c in codes:
        if c not in out:
            out.append(c)
    return out, evidence


def _behavior_checks(ip: str, ua: str, method: str, path: str) -> Tuple[List[str], Dict[str, str]]:
    """
    Behavior checks per session:
    - DOS-like: too many requests quickly
    - BRUTE_FORCE: too many login attempts quickly
    Returns (codes, evidence).
    """
    now = time.time()
    sk = session_key(ip, ua)

    codes: List[str] = []
    evidence: Dict[str, str] = {}

    # ---- DOS-like (all requests) ----
    rt = _REQUEST_TIMES.get(sk, [])
    rt.append(now)
    rt = _trim_times(rt, DOS_WINDOW_SECONDS, now)
    _REQUEST_TIMES[sk] = rt

    if len(rt) >= DOS_THRESHOLD:
        codes.append("DOS")
        evidence["DOS"] = f"{len(rt)} requests in {DOS_WINDOW_SECONDS}s window (threshold: {DOS_THRESHOLD})"

    # ---- BRUTE_FORCE (login endpoints) ----
    is_login_attempt = (
        method.upper() == "POST"
        and path in ("/account/login", "/api/login")
    )
    if is_login_attempt:
        lt = _LOGIN_ATTEMPTS.get(sk, [])
        lt.append(now)
        lt = _trim_times(lt, BRUTE_WINDOW_SECONDS, now)
        _LOGIN_ATTEMPTS[sk] = lt

        if len(lt) >= BRUTE_THRESHOLD:
            codes.append("BRUTE_FORCE")
            evidence["BRUTE_FORCE"] = f"{len(lt)} login attempts in {BRUTE_WINDOW_SECONDS}s window (threshold: {BRUTE_THRESHOLD})"

    return codes, evidence


def _check_sub_attacks(main_codes: List[str], text_blob: str) -> Tuple[List[str], List[str], Dict[str, str]]:
    """
    For each detected main attack code, check if any defined sub-attacks match.
    Returns:
      - sub_attack_hits: list of unique sub-attack IDs
      - sub_attack_labels: list of unique sub-attack names
      - sub_attack_evidence: dict mapping sub-attack ID -> matched snippet
    """
    hits = []
    labels = []
    evidence = {}
    upper_blob = text_blob.upper()

    for code in main_codes:
        if code not in ATTACKS:
            continue
            
        subs = ATTACKS[code].get("sub_attacks", [])
        for sub in subs:
            # Check if sub-attack pattern is in the request
            # We use the same URL-decoded blob as the main detector
            pat = sub.get("pattern", "")
            if pat and pat.upper() in upper_blob:
                sid = sub["id"]
                if sid not in hits:
                    hits.append(sid)
                    labels.append(sub["sub_name"])
                    evidence[sid] = f"Matched sub-attack pattern: {pat}"

    return hits, labels, evidence


def analyze_request(ip: str, method: str, path: str, query: str, body: str, user_agent: str) -> Tuple[List[str], int, Dict[str, str], Dict[str, any]]:
    """
    Returns:
      - codes: list of attack codes (SQLI, XSS, TRAVERSAL, BRUTE_FORCE, DOS, ...)
      - severity: max severity based on attack_dict.py
      - evidence: dict mapping each code to a human-readable evidence string
      - sub_attacks: dict containing hits, labels, and evidence for sub-attacks
    """

    blob = unquote_plus(f"{method} {path}?{query}\nUA:{user_agent}\n{body}")
    evidence: Dict[str, str] = {}

    # 1) Safe demo markers (SQLI_TEST, XSS_TEST, etc.)
    codes, marker_ev = marker_hits(blob)
    evidence.update(marker_ev)

    # 2) Recon detection (path-based, expanded list)
    if path in _RECON_PATHS and "RECON" not in codes:
        codes.append("RECON")
        evidence["RECON"] = f"Probed sensitive path: {path}"

    # 3) Scanner UA detection (real scanner signatures + SCANNER_TEST marker)
    ua_upper = (user_agent or "").upper()
    if "SCANNER_TEST" in ua_upper and "SCANNER" not in codes:
        codes.append("SCANNER")
        evidence["SCANNER"] = "Demo marker SCANNER_TEST in User-Agent"
    if "SCANNER" not in codes:
        for sig in _SCANNER_USER_AGENTS:
            if sig in ua_upper:
                codes.append("SCANNER")
                evidence["SCANNER"] = f"Known scanner signature: {sig}"
                break

    # 4) Safe pattern-based detections
    pattern_codes, pattern_ev = _safe_pattern_checks(method, path, query, body, user_agent)
    for c in pattern_codes:
        if c not in codes:
            codes.append(c)
    for k, v in pattern_ev.items():
        if k not in evidence:
            evidence[k] = v

    # 5) Behavior-based detections (honeypot concept implementation)
    behavior_codes, behavior_ev = _behavior_checks(ip or "unknown", user_agent or "", method, path)
    for c in behavior_codes:
        if c not in codes:
            codes.append(c)
    evidence.update(behavior_ev)

    # 6) Sub-attack detection (extension)
    # We pass the same URL-decoded blob used for main detection
    sub_hits, sub_labels, sub_evidence = _check_sub_attacks(codes, blob)
    
    sub_attacks_data = {
        "hits": sub_hits,
        "labels": sub_labels,
        "evidence": sub_evidence
    }

    severity = compute_severity(codes)
    return codes, severity, evidence, sub_attacks_data

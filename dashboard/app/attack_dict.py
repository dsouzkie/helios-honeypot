"""
Dashboard-side dictionary for:
- Proper attack names (human-readable)
- What/How/Impact/Prevention (for detailed report + PDF)
- Demo hints (safe triggers to generate logs)
- Severity (for scoring and highlighting)

Must match the fixed 10 buckets used across bait_app + dashboard.
"""

ATTACKS = {
    "SQLI": {
        "name": "SQL Injection",
        "what": "An attacker attempts to manipulate backend SQL queries using crafted input.",
        "how": "They inject SQL-like fragments into search/login parameters to bypass checks or extract data.",
        "impact": "Data leakage, authentication bypass, data modification/deletion, full DB compromise.",
        "prevention": [
            "Use parameterized queries / prepared statements everywhere.",
            "Apply strict input validation (allow-lists where possible).",
            "Use least-privilege DB accounts (separate read/write).",
            "Add WAF rules + alerting on SQLi patterns.",
        ],
        "demo": [
            "Helios site: Search box → type SQLI_TEST (safe marker) → Submit",
            "Or add to URL query: ?q=SQLI_TEST",
        ],
        "severity": 7,
    },

    "XSS": {
        "name": "Cross-Site Scripting (XSS)",
        "what": "Attacker injects script-like content that could execute in a victim’s browser.",
        "how": "They try to store/reflect payloads via forms/search fields (e.g., script tags / event handlers).",
        "impact": "Session theft, phishing, defacement, malicious redirects, credential capture.",
        "prevention": [
            "Escape/encode output in HTML templates.",
            "Use a strict Content Security Policy (CSP).",
            "Sanitize rich text inputs if allowed.",
            "Use HttpOnly + Secure + SameSite cookies.",
        ],
        "demo": [
            "Helios site: Search or Support form → type XSS_TEST (safe marker) → Submit",
        ],
        "severity": 6,
    },

    "TRAVERSAL": {
        "name": "Directory Traversal / LFI Attempt",
        "what": "Attempts to access files outside the intended directory using traversal patterns (../).",
        "how": "Attacker manipulates file/path parameters to reach sensitive files (configs, secrets).",
        "impact": "Exposure of secrets (.env), credentials, source code, system files.",
        "prevention": [
            "Never concatenate user input into filesystem paths.",
            "Use allow-listed IDs mapped to safe paths.",
            "Normalize + validate paths; block traversal patterns.",
            "Run service with least filesystem permissions.",
        ],
        "demo": [
            "Helios site: Any download/manual lookup → type TRAVERSAL_TEST (safe marker) → Submit",
        ],
        "severity": 6,
    },

    "SSRF": {
        "name": "Server-Side Request Forgery (SSRF)",
        "what": "Forces the server to make requests to internal/private resources.",
        "how": "Attacker supplies URLs like internal IPs, metadata endpoints, or internal DNS.",
        "impact": "Internal port scanning, metadata theft, internal API access, lateral movement.",
        "prevention": [
            "Block private IP ranges + link-local metadata endpoints.",
            "Use outbound allow-lists and validate resolved IPs.",
            "Disable redirects or validate final destination.",
            "Enforce egress firewall rules.",
        ],
        "demo": [
            "Helios site: URL preview-like input → type SSRF_TEST (safe marker) → Submit",
        ],
        "severity": 7,
    },

    "CMDI": {
        "name": "Command Injection",
        "what": "Attacker tries to execute OS commands via an unsafe input pipeline.",
        "how": "They inject shell metacharacters (; && |) into fields that may be used in system commands.",
        "impact": "Remote code execution, data theft, full server takeover.",
        "prevention": [
            "Never pass user input to shell commands.",
            "Use safe APIs (avoid shell=True).",
            "Strict allow-lists for command parameters.",
            "Run as non-root + sandboxing.",
        ],
        "demo": [
            "Helios site: Support form message → type CMDI_TEST (safe marker) → Submit",
        ],
        "severity": 8,
    },

    "UPLOAD": {
        "name": "Malicious File Upload",
        "what": "Attacker uploads dangerous files (web shells/scripts) or oversized files to harm the server.",
        "how": "Uses double extensions, disguised MIME, path tricks, or size abuse.",
        "impact": "Remote code execution, malware hosting, storage exhaustion.",
        "prevention": [
            "Verify file type by content (not extension only).",
            "Store uploads outside web root; randomize names.",
            "Limit file size + virus scan.",
            "Block executable types; strict MIME allow-list.",
        ],
        "demo": [
            "Helios site: Support upload → upload file named UPLOAD_TEST.txt (safe marker in filename)",
        ],
        "severity": 7,
    },

    "BRUTE_FORCE": {
        "name": "Brute Force / Credential Stuffing",
        "what": "Repeated login attempts to guess passwords or reuse leaked credentials.",
        "how": "High-frequency failed login requests from same IP/session.",
        "impact": "Account takeover, unauthorized access, privilege escalation.",
        "prevention": [
            "Rate limiting + progressive delays.",
            "Temporary lockout after N failures.",
            "Enable MFA for accounts.",
            "Breach-password checks + strong hashing.",
        ],
        "demo": [
            "Helios site: Login → enter wrong password repeatedly (e.g., 15 times quickly)",
        ],
        "severity": 8,
    },

    "SCANNER": {
        "name": "Automated Scanning / Recon",
        "what": "Bots scan common paths and known endpoints to find weaknesses.",
        "how": "Requests to wp-login.php, /.env, /admin, /phpmyadmin, etc. Often suspicious User-Agent.",
        "impact": "Discovers exposed files, weak admin panels, vulnerable services.",
        "prevention": [
            "Remove unused endpoints; protect admin routes.",
            "WAF/bot protection + block known scanner patterns.",
            "Hide admin paths; authentication everywhere.",
            "Alert on recon behavior (many 404/403 quickly).",
        ],
        "demo": [
            "Helios site: visit /admin or /.env or /wp-login.php (simulated recon)",
            "Or send User-Agent containing SCANNER_TEST",
        ],
        "severity": 5,
    },

    "DOS": {
        "name": "DoS-like High Request Rate",
        "what": "Unusually high traffic rate from a client in a short time window.",
        "how": "Flooding endpoints repeatedly to degrade availability.",
        "impact": "Performance degradation, downtime, increased costs.",
        "prevention": [
            "Rate limiting per IP/session + traffic shaping.",
            "Caching + circuit breakers.",
            "Autoscaling + queueing.",
            "WAF/CDN protections.",
        ],
        "demo": [
            "Helios site: refresh quickly or run a small local loop (demo only) to exceed threshold",
        ],
        "severity": 9,
    },

    "AUTH_BYPASS": {
        "name": "Unauthorized Admin / Auth Bypass Attempt",
        "what": "Attempts to access protected admin routes or bypass authorization.",
        "how": "Direct requests to /admin, /api/admin, guessing tokens/cookies.",
        "impact": "Unauthorized access, privilege escalation, sensitive data exposure.",
        "prevention": [
            "Strong authentication + authorization checks.",
            "Rotate secrets; secure session cookies.",
            "Least privilege roles; audit logs.",
            "Enable 2FA for admin accounts.",
        ],
        "demo": [
            "Helios site: visit /admin (should log as unauthorized access attempt)",
        ],
        "severity": 7,
    },
}

# Map detector codes (from bait_app logging) -> fixed dashboard buckets
CODE_MAP = {
    "SQLI": "SQLI",
    "XSS": "XSS",
    "TRAVERSAL": "TRAVERSAL",
    "SSRF": "SSRF",
    "CMDI": "CMDI",
    "UPLOAD": "UPLOAD",
    "BRUTE_FORCE": "BRUTE_FORCE",
    "DOS": "DOS",
    "SCANNER": "SCANNER",

    # Optional / alias codes that bait_app might emit:
    "RECON": "SCANNER",              # treat recon as scanning bucket
    "SENSITIVE_PATH": "AUTH_BYPASS", # admin/config probing
}

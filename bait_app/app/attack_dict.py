# 10 fixed attack categories. Each includes a safe demo marker
# and metadata used for classification and reporting.

ATTACKS = {
    "SQLI": {
        "name": "SQL Injection",
        "title": "SQL Injection Attempt (Test)",
        "marker": "SQLI_TEST",
        "what": "Tries to manipulate database queries through crafted input.",
        "how": "Typical patterns: ' OR 1=1 --, UNION SELECT, stacked queries, comment tricks.",
        "how_demo": "Go to Search and enter SQLI_TEST in the query field (or add ?q=SQLI_TEST).",
        "impact": "Authentication bypass, data leakage, data modification/deletion.",
        "prevention": [
            "Use parameterized queries / prepared statements.",
            "Validate input (allow-lists) and sanitize.",
            "Least-privilege DB user (no DROP/ALTER).",
            "WAF rules + alerting on SQLi patterns."
        ],
        "severity": 7,
    },

    "XSS": {
        "name": "Cross-Site Scripting (XSS)",
        "title": "Cross-Site Scripting Attempt (Test)",
        "marker": "XSS_TEST",
        "what": "Attempts to inject script-like content that could execute in a victim’s browser.",
        "how": "Typical patterns: <script>, onerror=, javascript: URLs, event handlers in HTML.",
        "how_demo": "Go to Search or Support form and enter XSS_TEST in any text field.",
        "impact": "Session theft, phishing, malicious redirects, UI defacement.",
        "prevention": [
            "Escape/encode output in HTML contexts.",
            "Use a strict Content-Security-Policy (CSP).",
            "Sanitize rich text input if allowed.",
            "Use HttpOnly/SameSite cookies."
        ],
        "severity": 6,
    },

    "TRAVERSAL": {
        "name": "Directory Traversal",
        "title": "Path Traversal / Local File Inclusion Attempt (Test)",
        "marker": "TRAVERSAL_TEST",
        "what": "Attempts to access files outside the intended directory using traversal patterns.",
        "how": "Typical patterns: ../, ..\\, encoded traversal (%2e%2e%2f), targeting .env/config files.",
        "how_demo": "Use your 'Download/Manual lookup' input and enter TRAVERSAL_TEST.",
        "impact": "Reading secrets (.env), configs, credentials, source code, private files.",
        "prevention": [
            "Normalize and validate paths; reject traversal.",
            "Restrict file access to a safe directory.",
            "Run service with minimal filesystem permissions."
        ],
        "severity": 6,
    },

    "RECON": {
        "name": "Recon / Endpoint Probing",
        "title": "Recon / Sensitive Endpoint Probe",
        "marker": "RECON_TEST",
        "what": "Probing for admin panels, config files, or known framework endpoints.",
        "how": "Typical behavior: visiting common paths like /admin, /.env, /wp-login.php, /phpmyadmin.",
        "how_demo": "Visit /admin or /.env or /wp-login.php to simulate recon.",
        "impact": "Finds exposed panels/files, helps attacker plan the next exploit.",
        "prevention": [
            "Disable unused endpoints; protect admin routes.",
            "IP allow-lists for admin endpoints where possible.",
            "Rate-limit repeated probes and alert."
        ],
        "severity": 5,
    },

    "BRUTE_FORCE": {
        "name": "Brute Force / Credential Stuffing",
        "title": "Brute Force / Credential Stuffing (Behavior-based)",
        "marker": "BRUTE_TEST",
        "what": "Repeated login attempts to guess passwords or reuse leaked credentials.",
        "how": "High-frequency login attempts with many passwords (or many usernames).",
        "how_demo": "Submit wrong logins rapidly (e.g., 15+ attempts in ~2 minutes).",
        "impact": "Account takeover, privilege escalation, lateral movement.",
        "prevention": [
            "Rate limiting + progressive delays.",
            "Temporary lockout after N failures.",
            "Enable MFA.",
            "Strong password policy + breached-password checks."
        ],
        "severity": 8,
    },

    "SCANNER": {
        "name": "Automated Scanner / Bot",
        "title": "Automated Scanner / Bot Activity",
        "marker": "SCANNER_TEST",
        "what": "Automated tools enumerating endpoints and common vulnerabilities.",
        "how": "Typical behavior: many 404/403 hits, suspicious User-Agent, rapid path enumeration.",
        "how_demo": "Send requests with User-Agent containing SCANNER_TEST (or use curl quickly).",
        "impact": "Maps attack surface; finds weak endpoints and misconfigurations.",
        "prevention": [
            "Rate-limit and block suspicious clients at edge/WAF.",
            "Alert on high-rate 404/403 patterns.",
            "Require auth for sensitive resources."
        ],
        "severity": 5,
    },

    "CMDI": {
        "name": "Command Injection",
        "title": "Command Injection Attempt (Test)",
        "marker": "CMDI_TEST",
        "what": "Attempt to execute operating system commands through user input.",
        "how": "Typical patterns: ; whoami, && cat /etc/passwd, | powershell ...",
        "how_demo": "Put CMDI_TEST in the Support form 'Issue/Message' field.",
        "impact": "Remote code execution, data theft, persistence, server takeover.",
        "prevention": [
            "Never pass user input to shell commands.",
            "Use safe library APIs (no shell=True).",
            "Strict allow-lists for command parameters if unavoidable."
        ],
        "severity": 8,
    },

    "SSRF": {
        "name": "Server-Side Request Forgery (SSRF)",
        "title": "Server-Side Request Forgery (SSRF) Attempt (Test)",
        "marker": "SSRF_TEST",
        "what": "Tries to make the server fetch internal/forbidden network resources.",
        "how": "Typical targets: 127.0.0.1, internal DNS, cloud metadata (169.254.169.254).",
        "how_demo": "Use your 'URL Preview' feature and enter SSRF_TEST in the URL field.",
        "impact": "Internal port scanning, metadata theft, internal API access.",
        "prevention": [
            "Block internal IP ranges + metadata endpoints.",
            "Allow-list outbound domains.",
            "Use egress firewall rules."
        ],
        "severity": 7,
    },

    "UPLOAD": {
        "name": "Malicious File Upload",
        "title": "Malicious File Upload Attempt (Test)",
        "marker": "UPLOAD_TEST",
        "what": "Attempts to upload dangerous files that could execute or harm the server.",
        "how": "Typical tricks: double extensions, fake MIME type, oversized uploads, webshells.",
        "how_demo": "Upload a file with name containing UPLOAD_TEST via support upload form.",
        "impact": "RCE, malware hosting, storage exhaustion.",
        "prevention": [
            "Allow-list file types and verify content (not just extension).",
            "Store uploads outside web root.",
            "Scan files; rename files safely."
        ],
        "severity": 7,
    },

    "DOS": {
        "name": "DoS / High Request Rate",
        "title": "DoS-like High Request Rate (Behavior-based)",
        "marker": "DOS_TEST",
        "what": "High-rate traffic aiming to reduce availability.",
        "how": "Repeated rapid requests to exhaust CPU/memory/threads or saturate bandwidth.",
        "how_demo": "Refresh rapidly or run a local loop request script to exceed threshold.",
        "impact": "Slowdown, downtime, service instability.",
        "prevention": [
            "Rate limiting and traffic shaping.",
            "Caching/CDN/WAF protections.",
            "Autoscaling and circuit breakers."
        ],
        "severity": 9,
    },
}

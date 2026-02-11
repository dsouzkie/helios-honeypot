# 10 fixed attack categories with sub-attack intelligence.
# Each includes a safe demo marker and metadata for classification/reporting.
# Sub-attacks sourced from ATTACK_TRIGGERS.md.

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
    "RECON": "RECON",

    # Optional / alias codes that bait_app might emit:
    "SENSITIVE_PATH": "RECON",
}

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
            "Use parameterized queries (Prepared Statements) for all DB access.",
            "Input validation: allow-list only expected characters.",
            "Least Privilege: run DB service as low-privilege user.",
            "WAF rules + alerting on SQLi patterns."
        ],
        "severity": 9,
        "sub_attacks": [
            {
                "id": "sqli_error_enum",
                "pattern": "1=1 --",
                "sub_name": "Error-Based Enumeration",
                "description": "Injects a tautology (always true) to bypass authentication or force database errors.",
                "why_attacker_uses_it": "To quickly map database structure or bypass login forms.",
                "impact": "Authentication bypass, database structure disclosure.",
                "prevention": ["Disable verbose database error messages in production.", "Generic error pages."]
            },
            {
                "id": "sqli_union",
                "pattern": "UNION SELECT",
                "sub_name": "Union-Based Data Extraction",
                "description": "Appends a UNION SELECT to extract data from other tables/columns.",
                "why_attacker_uses_it": "To read arbitrary data (usernames, passwords, secrets) from the database.",
                "impact": "Full data exfiltration from any accessible table.",
                "prevention": ["Parameterized queries.", "Least privilege DB user with minimal table access."]
            },
            {
                "id": "sqli_stacked",
                "pattern": "DROP TABLE",
                "sub_name": "Destructive Stacked Query",
                "description": "Uses stacked queries (semicolons) to execute destructive commands like DROP TABLE.",
                "why_attacker_uses_it": "To destroy data, cover tracks, or cause denial of service.",
                "impact": "Data loss, service outage.",
                "prevention": ["Disable multi-statement execution.", "Regular backups.", "Least privilege DB user."]
            },
            {
                "id": "sqli_time_blind",
                "pattern": "SLEEP(",
                "sub_name": "Time-Based Blind SQLi",
                "description": "Uses SLEEP/WAITFOR DELAY/PG_SLEEP to infer data via response timing.",
                "why_attacker_uses_it": "To extract data one bit at a time when no error messages are visible.",
                "impact": "Slow but complete data exfiltration.",
                "prevention": ["Parameterized queries.", "Set query timeouts.", "Monitor slow queries."]
            },
            {
                "id": "sqli_waitfor",
                "pattern": "WAITFOR DELAY",
                "sub_name": "MSSQL Time-Based Blind",
                "description": "Uses WAITFOR DELAY to detect SQL injection on Microsoft SQL Server.",
                "why_attacker_uses_it": "Time-based blind extraction on MSSQL targets.",
                "impact": "Data exfiltration, server resource exhaustion.",
                "prevention": ["Parameterized queries.", "Query timeout limits."]
            },
            {
                "id": "sqli_benchmark",
                "pattern": "BENCHMARK(",
                "sub_name": "CPU-Based Blind SQLi",
                "description": "Uses BENCHMARK to cause CPU load, inferring data from response delays.",
                "why_attacker_uses_it": "Alternative blind technique when SLEEP is blocked.",
                "impact": "Data exfiltration, potential DoS via CPU exhaustion.",
                "prevention": ["Parameterized queries.", "Block known SQLi functions at WAF."]
            },
            {
                "id": "sqli_order_by",
                "pattern": "' ORDER BY",
                "sub_name": "Column Count Enumeration",
                "description": "Uses ORDER BY with incrementing numbers to determine how many columns a query returns.",
                "why_attacker_uses_it": "Required setup step before UNION-based extraction.",
                "impact": "Database schema disclosure.",
                "prevention": ["Strict input validation on sort parameters."]
            },
            {
                "id": "sqli_group_by",
                "pattern": "' GROUP BY",
                "sub_name": "Group-By Injection",
                "description": "Injects a GROUP BY clause to probe column names and table structure.",
                "why_attacker_uses_it": "Testing for SQL injection vulnerabilities in aggregation logic.",
                "impact": "Database schema disclosure.",
                "prevention": ["Strict input validation on sort/group parameters."]
            },
            {
                "id": "sqli_having",
                "pattern": "' HAVING",
                "sub_name": "HAVING Clause Injection",
                "description": "Injects HAVING clause to trigger error messages that reveal column names.",
                "why_attacker_uses_it": "Error-based enumeration of column/table structure.",
                "impact": "Database schema disclosure.",
                "prevention": ["Disable verbose error messages.", "Input validation."]
            },
            {
                "id": "sqli_file_read",
                "pattern": "LOAD_FILE",
                "sub_name": "File Read via SQLi",
                "description": "Attempts to read sensitive system files (e.g., /etc/passwd) through the database.",
                "why_attacker_uses_it": "To steal system configuration, secrets, or password hashes.",
                "impact": "Full system compromise, sensitive data exposure.",
                "prevention": ["Disable FILE privileges for the database user.", "Run DB in chroot jail."]
            },
            {
                "id": "sqli_file_write",
                "pattern": "INTO OUTFILE",
                "sub_name": "Write File via SQLi",
                "description": "Attempts to write a malicious file (webshell) to the server using SQL output.",
                "why_attacker_uses_it": "To plant a backdoor or webshell for persistent remote access.",
                "impact": "Remote Code Execution (RCE), full system takeover.",
                "prevention": ["Disable FILE privileges.", "Ensure webroot is not writable by DB user."]
            },
            {
                "id": "sqli_xml_extract",
                "pattern": "EXTRACTVALUE",
                "sub_name": "XML-Based Extraction",
                "description": "Uses XML parsing errors (XPath injection) to extract data from the database.",
                "why_attacker_uses_it": "To read data when standard error messages are suppressed but XML errors leak.",
                "impact": "Data exfiltration.",
                "prevention": ["Patch database system.", "Avoid passing user input to XML functions."]
            },
            {
                "id": "sqli_xml_update",
                "pattern": "UPDATEXML",
                "sub_name": "XML Update Extraction",
                "description": "Another XML-based vector (similar to ExtractValue) to dump data via error messages.",
                "why_attacker_uses_it": "Alternate method when ExtractValue is blocked or not applicable.",
                "impact": "Data exfiltration.",
                "prevention": ["Input validation.", "Disable XML database features if unused."]
            },
            {
                "id": "sqli_mssql_cmd",
                "pattern": "xp_cmdshell",
                "sub_name": "MSSQL Command Execution",
                "description": "Attempts to execute OS commands via the xp_cmdshell stored procedure in SQL Server.",
                "why_attacker_uses_it": "To gain shell access on the underlying Windows server.",
                "impact": "Full system takeover.",
                "prevention": ["Disable xp_cmdshell (default in modern MSSQL).", "Run SQL Server with minimal OS privileges."]
            },
            {
                "id": "sqli_comment_bypass",
                "pattern": "/**/",
                "sub_name": "Comment-Based Filter Bypass",
                "description": "Uses inline SQL comments to evade WAF rules and keyword filters.",
                "why_attacker_uses_it": "To bypass input filters that block common SQLi keywords.",
                "impact": "Filter evasion leading to successful injection.",
                "prevention": ["Use parameterized queries (not regex-based filtering).", "Normalize input before validation."]
            },
            {
                "id": "sqli_info_schema",
                "pattern": "INFORMATION_SCHEMA",
                "sub_name": "Schema Enumeration",
                "description": "Queries INFORMATION_SCHEMA to discover all tables, columns, and data types in the database.",
                "why_attacker_uses_it": "To map the entire database structure before targeted extraction.",
                "impact": "Full database schema disclosure.",
                "prevention": ["Restrict access to INFORMATION_SCHEMA views.", "Least privilege DB user."]
            }
        ]
    },

    "XSS": {
        "name": "Cross-Site Scripting (XSS)",
        "title": "Cross-Site Scripting Attempt (Test)",
        "marker": "XSS_TEST",
        "what": "Attempts to inject script-like content that could execute in a victim's browser.",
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
        "sub_attacks": [
            {
                "id": "xss_script_tag",
                "pattern": "<SCRIPT",
                "sub_name": "Script Tag Injection",
                "description": "Injects a <script> tag to execute arbitrary JavaScript in the victim's browser.",
                "why_attacker_uses_it": "The most common XSS vector — runs any JS code including cookie theft and keylogging.",
                "impact": "Session hijacking, credential theft, malware delivery.",
                "prevention": ["Escape HTML output.", "Strict CSP blocking inline scripts."]
            },
            {
                "id": "xss_img_error",
                "pattern": "ONERROR=",
                "sub_name": "Image Error Handler XSS",
                "description": "Uses an <img> tag with a broken src and onerror handler to execute JavaScript.",
                "why_attacker_uses_it": "Bypasses filters that only block <script> tags but allow images.",
                "impact": "JavaScript execution in victim's context.",
                "prevention": ["Strip event handler attributes from user content.", "CSP."]
            },
            {
                "id": "xss_svg",
                "pattern": "<SVG",
                "sub_name": "SVG Injection",
                "description": "Injects an SVG element with onload or other event handlers.",
                "why_attacker_uses_it": "SVG tags are often not filtered by basic XSS defenses.",
                "impact": "JavaScript execution.",
                "prevention": ["Sanitize SVG elements.", "CSP."]
            },
            {
                "id": "xss_iframe",
                "pattern": "<IFRAME",
                "sub_name": "Iframe Injection",
                "description": "Injects an iframe to load external malicious content or JavaScript URIs.",
                "why_attacker_uses_it": "To embed phishing pages, keyloggers, or exploit kits inside the target site.",
                "impact": "Phishing, credential theft, malware delivery.",
                "prevention": ["Disallow iframe in user content.", "X-Frame-Options header."]
            },
            {
                "id": "xss_body_event",
                "pattern": "ONLOAD=",
                "sub_name": "Body/Element Load Handler",
                "description": "Uses onload event on body, img, or other elements to auto-execute JavaScript.",
                "why_attacker_uses_it": "Executes immediately without user interaction.",
                "impact": "Automatic JavaScript execution on page load.",
                "prevention": ["Strip event handlers from user-supplied HTML."]
            },
            {
                "id": "xss_js_protocol",
                "pattern": "JAVASCRIPT:",
                "sub_name": "JavaScript Protocol Injection",
                "description": "Uses javascript: URI scheme in href, src, or other URL attributes.",
                "why_attacker_uses_it": "Executes JS when a user clicks a link or loads a resource.",
                "impact": "Code execution via URL handlers.",
                "prevention": ["Validate and restrict URL schemes to http/https only."]
            },
            {
                "id": "xss_cookie_theft",
                "pattern": "DOCUMENT.COOKIE",
                "sub_name": "Cookie Theft",
                "description": "Accesses document.cookie to steal session tokens and authentication cookies.",
                "why_attacker_uses_it": "To hijack user sessions and impersonate victims.",
                "impact": "Complete session hijacking, account takeover.",
                "prevention": ["HttpOnly cookie flag.", "SameSite cookie attribute.", "CSP."]
            },
            {
                "id": "xss_eval",
                "pattern": "EVAL(",
                "sub_name": "Eval-Based Execution",
                "description": "Uses eval() to dynamically execute constructed JavaScript strings.",
                "why_attacker_uses_it": "To obfuscate payloads and bypass string-matching filters.",
                "impact": "Arbitrary JavaScript execution.",
                "prevention": ["CSP with script-src restrictions.", "Never use eval on user input."]
            },
            {
                "id": "xss_mouse_event",
                "pattern": "ONMOUSEOVER=",
                "sub_name": "Mouse Event Handler",
                "description": "Injects onmouseover/onclick events to trigger JavaScript on user interaction.",
                "why_attacker_uses_it": "Triggers when user hovers over or clicks injected elements.",
                "impact": "JavaScript execution on interaction.",
                "prevention": ["Sanitize all event handler attributes."]
            },
            {
                "id": "xss_encoded",
                "pattern": "%3CSCRIPT",
                "sub_name": "URL-Encoded XSS",
                "description": "URL-encodes the <script> tag to bypass input filters.",
                "why_attacker_uses_it": "Evades filters that check raw input but not decoded input.",
                "impact": "Filter bypass leading to script execution.",
                "prevention": ["Decode input before validation.", "Output encoding."]
            },
            {
                "id": "xss_focus_event",
                "pattern": "ONFOCUS=",
                "sub_name": "Autofocus Exploit",
                "description": "Uses onfocus with autofocus attribute to execute JS without user action.",
                "why_attacker_uses_it": "Auto-executes payload when the page loads.",
                "impact": "Automatic JavaScript execution.",
                "prevention": ["Strip event handler attributes.", "CSP."]
            },
            {
                "id": "xss_dom_write",
                "pattern": "DOCUMENT.WRITE",
                "sub_name": "DOM Manipulation",
                "description": "Uses document.write() to inject content directly into the page DOM.",
                "why_attacker_uses_it": "To rewrite page content for phishing or inject malicious scripts.",
                "impact": "Page defacement, phishing, script injection.",
                "prevention": ["Avoid document.write().", "CSP."]
            },
            {
                "id": "xss_redirect",
                "pattern": "WINDOW.LOCATION",
                "sub_name": "Malicious Redirect",
                "description": "Modifies window.location to redirect victims to attacker-controlled sites.",
                "why_attacker_uses_it": "To redirect to phishing pages or exploit kits.",
                "impact": "Credential theft via phishing, malware delivery.",
                "prevention": ["CSP.", "Validate redirect targets."]
            }
        ]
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
        "sub_attacks": [
            {
                "id": "traversal_unix",
                "pattern": "../",
                "sub_name": "Unix Path Traversal",
                "description": "Uses ../ sequences to navigate up directories on Unix/Linux systems.",
                "why_attacker_uses_it": "To read files outside the web root (configs, secrets, passwd).",
                "impact": "Sensitive file disclosure.",
                "prevention": ["Normalize paths and reject any containing '..'.", "Chroot the application."]
            },
            {
                "id": "traversal_windows",
                "pattern": "..\\",
                "sub_name": "Windows Backslash Traversal",
                "description": "Uses ..\\ sequences to navigate directories on Windows systems.",
                "why_attacker_uses_it": "Targeting Windows servers that use backslash path separators.",
                "impact": "Access to Windows system files (SAM, registry hives).",
                "prevention": ["Normalize both / and \\ separators.", "Path validation."]
            },
            {
                "id": "traversal_encoded",
                "pattern": "%2E%2E",
                "sub_name": "URL-Encoded Traversal",
                "description": "URL-encodes the dots or slashes to bypass basic traversal filters.",
                "why_attacker_uses_it": "To evade input validation that checks for literal '../' strings.",
                "impact": "Filter bypass leading to file access.",
                "prevention": ["Decode input before path validation.", "Canonicalize paths."]
            },
            {
                "id": "traversal_etc_passwd",
                "pattern": "/etc/passwd",
                "sub_name": "Unix Credential File Access",
                "description": "Targets /etc/passwd to read user accounts on Unix/Linux systems.",
                "why_attacker_uses_it": "To enumerate system users and identify targets for further attack.",
                "impact": "User account enumeration, aids privilege escalation.",
                "prevention": ["Block access to system directories.", "Chroot the application."]
            },
            {
                "id": "traversal_etc_shadow",
                "pattern": "/etc/shadow",
                "sub_name": "Shadow File Access",
                "description": "Targets /etc/shadow to read password hashes for offline cracking.",
                "why_attacker_uses_it": "To obtain password hashes for brute-force cracking.",
                "impact": "Full credential compromise.",
                "prevention": ["Restrict file permissions.", "Run application as unprivileged user."]
            },
            {
                "id": "traversal_win_system",
                "pattern": "system32",
                "sub_name": "Windows System File Access",
                "description": "Targets Windows system32 directory for SAM file or system binaries.",
                "why_attacker_uses_it": "To read Windows password database or system configuration.",
                "impact": "Windows credential compromise.",
                "prevention": ["Path validation.", "Run service as low-privilege account."]
            }
        ]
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
        "severity": 3,
        "sub_attacks": [
            {
                "id": "recon_admin",
                "pattern": "/admin",
                "sub_name": "Admin Panel Probing",
                "description": "Attempts to locate administrative interfaces.",
                "why_attacker_uses_it": "To access privileged functionality.",
                "impact": "Privilege escalation.",
                "prevention": ["Rename admin paths.", "Restrict access by IP.", "MFA."]
            },
            {
                "id": "recon_env",
                "pattern": ".env",
                "sub_name": "Environment File Leakage",
                "description": "Looking for exposed .env files containing secrets and credentials.",
                "why_attacker_uses_it": "To find hardcoded secrets, database credentials, or API keys.",
                "impact": "Full system compromise via leaked secrets.",
                "prevention": ["Ensure .env files are outside webroot.", "Deny access to dotfiles."]
            },
            {
                "id": "recon_git",
                "pattern": ".git",
                "sub_name": "Source Code Exposure",
                "description": "Looking for exposed .git or .svn repositories.",
                "why_attacker_uses_it": "To download entire source code history.",
                "impact": "Intellectual property theft, secret leakage.",
                "prevention": ["Deny access to .git directories globally."]
            },
            {
                "id": "recon_wordpress",
                "pattern": "wp-",
                "sub_name": "WordPress Probing",
                "description": "Probing for WordPress login, admin, and configuration files.",
                "why_attacker_uses_it": "WordPress is widely deployed; known vulnerabilities are common.",
                "impact": "Admin access, plugin exploitation, site takeover.",
                "prevention": ["Block wp-* paths if not running WordPress.", "Keep WP updated."]
            },
            {
                "id": "recon_phpmyadmin",
                "pattern": "phpmyadmin",
                "sub_name": "phpMyAdmin Access",
                "description": "Looking for exposed phpMyAdmin database management interface.",
                "why_attacker_uses_it": "Direct database access via web interface.",
                "impact": "Full database compromise.",
                "prevention": ["Remove or restrict phpMyAdmin access.", "IP whitelist."]
            },
            {
                "id": "recon_actuator",
                "pattern": "actuator",
                "sub_name": "Spring Boot Actuator",
                "description": "Probing for Spring Boot actuator endpoints that expose internal app state.",
                "why_attacker_uses_it": "To access environment variables, health info, and configuration.",
                "impact": "Information disclosure, credential leakage.",
                "prevention": ["Disable actuator in production.", "Require authentication."]
            },
            {
                "id": "recon_swagger",
                "pattern": "swagger",
                "sub_name": "API Documentation Exposure",
                "description": "Looking for exposed Swagger/OpenAPI documentation.",
                "why_attacker_uses_it": "To map all API endpoints and find attack vectors.",
                "impact": "Complete API surface mapping.",
                "prevention": ["Disable Swagger in production.", "Require authentication."]
            },
            {
                "id": "recon_graphql",
                "pattern": "graphql",
                "sub_name": "GraphQL Endpoint Probing",
                "description": "Looking for exposed GraphQL endpoints for introspection queries.",
                "why_attacker_uses_it": "GraphQL introspection reveals the entire API schema.",
                "impact": "Full API schema disclosure.",
                "prevention": ["Disable introspection in production.", "Require authentication."]
            },
            {
                "id": "recon_backup",
                "pattern": ".sql",
                "sub_name": "Backup File Search",
                "description": "Looking for database dumps or backup archives.",
                "why_attacker_uses_it": "To steal mass data without authentication.",
                "impact": "Massive data breach.",
                "prevention": ["Don't store backups in webroot."]
            },
            {
                "id": "recon_debug",
                "pattern": "/debug",
                "sub_name": "Debug Interface Probing",
                "description": "Looking for exposed debug consoles or endpoints.",
                "why_attacker_uses_it": "Debug interfaces often have code execution capabilities.",
                "impact": "Remote Code Execution.",
                "prevention": ["Disable debug endpoints in production.", "Remove debug middleware."]
            },
            {
                "id": "recon_server_status",
                "pattern": "server-status",
                "sub_name": "Server Status Page",
                "description": "Looking for Apache/Nginx server-status or server-info pages.",
                "why_attacker_uses_it": "To discover internal URLs, client IPs, and server configuration.",
                "impact": "Information disclosure, internal network mapping.",
                "prevention": ["Disable server-status.", "Restrict to localhost only."]
            },
            {
                "id": "recon_phpinfo",
                "pattern": "phpinfo",
                "sub_name": "PHP Info Disclosure",
                "description": "Looking for phpinfo.php which exposes full server configuration.",
                "why_attacker_uses_it": "Reveals PHP version, extensions, paths, and environment variables.",
                "impact": "Significant information disclosure.",
                "prevention": ["Remove phpinfo.php files.", "Disable in production."]
            },
            {
                "id": "recon_aws_creds",
                "pattern": ".aws",
                "sub_name": "AWS Credential Probing",
                "description": "Looking for exposed AWS credential files.",
                "why_attacker_uses_it": "To steal AWS access keys for cloud account takeover.",
                "impact": "Cloud infrastructure compromise.",
                "prevention": ["Never store AWS credentials in webroot.", "Use IAM roles instead."]
            },
            {
                "id": "recon_ssh",
                "pattern": ".ssh",
                "sub_name": "SSH Key Probing",
                "description": "Looking for exposed SSH private keys.",
                "why_attacker_uses_it": "SSH keys grant direct server access without passwords.",
                "impact": "Direct server access.",
                "prevention": ["Restrict file permissions.", "Never expose .ssh directory."]
            }
        ]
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
        "severity": 5,
        "sub_attacks": [
            {
                "id": "brute_force_high_rate",
                "pattern": "BRUTE_FORCE",
                "sub_name": "High-Rate Credential Stuffing",
                "description": "Rapid, automated login attempts using list of users/passwords.",
                "why_attacker_uses_it": "To find valid credentials via trial and error.",
                "impact": "Account takeover.",
                "prevention": ["Implement exponential backoff.", "Account lockout policies.", "MFA."]
            }
        ]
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
        "sub_attacks": [
            {
                "id": "scanner_sqlmap",
                "pattern": "sqlmap",
                "sub_name": "SQLMap Activity",
                "description": "Detected signature of SQLMap, an automated SQL injection tool.",
                "why_attacker_uses_it": "To automatically find and exploit SQLi flaws.",
                "impact": "Database compromise.",
                "prevention": ["Block known scanner User-Agents.", "Rate limiting."]
            },
            {
                "id": "scanner_nikto",
                "pattern": "Nikto",
                "sub_name": "Nikto Scan",
                "description": "Detected Nikto web server scanner.",
                "why_attacker_uses_it": "To find default files, outdated software, and misconfigurations.",
                "impact": "Information disclosure.",
                "prevention": ["Keep server software updated.", "Disable unused modules."]
            },
            {
                "id": "scanner_nmap",
                "pattern": "Nmap",
                "sub_name": "Nmap Scripting Engine",
                "description": "Detected Nmap NSE scripts probing HTTP service.",
                "why_attacker_uses_it": "Network mapping and vulnerability scanning.",
                "impact": "Service enumeration.",
                "prevention": ["Firewall rules.", "IDS/IPS."]
            },
            {
                "id": "scanner_burp",
                "pattern": "Burp",
                "sub_name": "Burp Suite",
                "description": "Detected Burp Suite proxy/scanner traffic.",
                "why_attacker_uses_it": "Manual or automated web app security testing.",
                "impact": "Varied (depends on attack payloads used).",
                "prevention": ["Standard security monitoring."]
            },
            {
                "id": "scanner_acunetix",
                "pattern": "Acunetix",
                "sub_name": "Acunetix Scanner",
                "description": "Detected Acunetix commercial web vulnerability scanner.",
                "why_attacker_uses_it": "Comprehensive automated vulnerability scanning.",
                "impact": "Full attack surface mapping and exploitation.",
                "prevention": ["Block known scanner signatures.", "WAF rules."]
            },
            {
                "id": "scanner_gobuster",
                "pattern": "gobuster",
                "sub_name": "Gobuster Directory Bruter",
                "description": "Detected Gobuster, a directory/file brute-force tool.",
                "why_attacker_uses_it": "To discover hidden paths, admin panels, and backup files.",
                "impact": "Hidden endpoint discovery.",
                "prevention": ["Rate limit 404 responses.", "Block suspicious UAs."]
            },
            {
                "id": "scanner_ffuf",
                "pattern": "ffuf",
                "sub_name": "FFUF Fuzzer",
                "description": "Detected FFUF (Fuzz Faster U Fool), a fast web fuzzer.",
                "why_attacker_uses_it": "High-speed content discovery and parameter fuzzing.",
                "impact": "Rapid attack surface enumeration.",
                "prevention": ["Rate limiting.", "WAF rules."]
            },
            {
                "id": "scanner_nuclei",
                "pattern": "Nuclei",
                "sub_name": "Nuclei Scanner",
                "description": "Detected Nuclei, a template-based vulnerability scanner.",
                "why_attacker_uses_it": "To test hundreds of known CVEs and misconfigurations automatically.",
                "impact": "Exploitation of known vulnerabilities.",
                "prevention": ["Patch management.", "Block scanner signatures."]
            },
            {
                "id": "scanner_nessus",
                "pattern": "Nessus",
                "sub_name": "Nessus Vulnerability Scanner",
                "description": "Detected Nessus, a widely used vulnerability scanner.",
                "why_attacker_uses_it": "Enterprise-grade vulnerability assessment.",
                "impact": "Comprehensive vulnerability mapping.",
                "prevention": ["Network segmentation.", "IDS/IPS."]
            },
            {
                "id": "scanner_python",
                "pattern": "python-requests",
                "sub_name": "Python Script Activity",
                "description": "Detected Python requests library in User-Agent.",
                "why_attacker_uses_it": "Custom scripts for scraping, fuzzing, or automated attacks.",
                "impact": "Automated attack execution.",
                "prevention": ["Require browser-like User-Agents.", "CAPTCHA for sensitive actions."]
            },
            {
                "id": "scanner_curl",
                "pattern": "curl/",
                "sub_name": "cURL Tool Activity",
                "description": "Detected curl command-line tool.",
                "why_attacker_uses_it": "Manual probing, scripted attacks, or API testing.",
                "impact": "Manual reconnaissance.",
                "prevention": ["Monitor non-browser User-Agents."]
            },
            {
                "id": "scanner_wget",
                "pattern": "Wget/",
                "sub_name": "Wget Downloader",
                "description": "Detected Wget, commonly used for site mirroring and bulk downloads.",
                "why_attacker_uses_it": "To mirror entire websites or download sensitive files.",
                "impact": "Content theft, sensitive file access.",
                "prevention": ["Rate limiting.", "robots.txt enforcement."]
            },
            {
                "id": "scanner_masscan",
                "pattern": "masscan",
                "sub_name": "Masscan Port Scanner",
                "description": "Detected Masscan, an extremely fast port scanner.",
                "why_attacker_uses_it": "To scan millions of IPs for open HTTP ports.",
                "impact": "Service discovery at scale.",
                "prevention": ["Firewall rules.", "Rate limiting at edge."]
            }
        ]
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
        "sub_attacks": [
            {
                "id": "cmdi_semicolon",
                "pattern": "; WHOAMI",
                "sub_name": "Semicolon Command Chaining",
                "description": "Uses semicolons to chain additional commands after the intended one.",
                "why_attacker_uses_it": "To run arbitrary commands sequentially after the legitimate command.",
                "impact": "Remote Code Execution (RCE).",
                "prevention": ["Avoid shell execution functions (system, exec).", "Use parameterized APIs."]
            },
            {
                "id": "cmdi_and_chain",
                "pattern": "&& WHOAMI",
                "sub_name": "AND-Chain Execution",
                "description": "Uses && to execute a command only if the previous one succeeds.",
                "why_attacker_uses_it": "To conditionally execute payload after a legitimate command.",
                "impact": "RCE.",
                "prevention": ["Input validation.", "No shell=True."]
            },
            {
                "id": "cmdi_or_chain",
                "pattern": "|| WHOAMI",
                "sub_name": "OR-Chain Execution",
                "description": "Uses || to execute a command if the previous one fails.",
                "why_attacker_uses_it": "To ensure payload runs regardless of the first command's result.",
                "impact": "RCE.",
                "prevention": ["Input validation.", "No shell=True."]
            },
            {
                "id": "cmdi_pipe",
                "pattern": "| BASE64",
                "sub_name": "Command Piping",
                "description": "Pipes output of one command to another for data encoding/exfiltration.",
                "why_attacker_uses_it": "To chain tools together (e.g., cat /etc/passwd | base64).",
                "impact": "RCE, data exfiltration.",
                "prevention": ["Avoid invoking shell interpreters."]
            },
            {
                "id": "cmdi_subshell",
                "pattern": "$(WHOAMI)",
                "sub_name": "Subshell Execution",
                "description": "Embeds a command within another using $() syntax.",
                "why_attacker_uses_it": "To pass the output of one command as input to another.",
                "impact": "RCE, information disclosure.",
                "prevention": ["Strict input validation (alphanumeric only)."]
            },
            {
                "id": "cmdi_backtick",
                "pattern": "`WHOAMI`",
                "sub_name": "Backtick Execution",
                "description": "Uses backtick syntax to execute embedded commands.",
                "why_attacker_uses_it": "Alternative to $() for command substitution.",
                "impact": "RCE.",
                "prevention": ["Filter backtick characters.", "Avoid shell execution."]
            },
            {
                "id": "cmdi_file_read",
                "pattern": "; CAT ",
                "sub_name": "File Read via Command Injection",
                "description": "Uses cat to read file contents through injected commands.",
                "why_attacker_uses_it": "To read secrets, configs, and credential files.",
                "impact": "Sensitive data disclosure.",
                "prevention": ["No shell execution.", "Chroot the application."]
            },
            {
                "id": "cmdi_curl_download",
                "pattern": "; CURL ",
                "sub_name": "Payload Download via cURL",
                "description": "Uses curl to download malicious payloads from attacker's server.",
                "why_attacker_uses_it": "To download and execute malware, reverse shells, or toolkits.",
                "impact": "Malware infection, persistent backdoor.",
                "prevention": ["Block outbound connections.", "Egress filtering."]
            },
            {
                "id": "cmdi_wget_download",
                "pattern": "; WGET ",
                "sub_name": "Payload Download via Wget",
                "description": "Uses wget to download files from attacker-controlled servers.",
                "why_attacker_uses_it": "Alternative to curl for payload delivery.",
                "impact": "Malware infection.",
                "prevention": ["Egress filtering.", "Block wget execution."]
            },
            {
                "id": "cmdi_destructive",
                "pattern": "; RM ",
                "sub_name": "Destructive Command",
                "description": "Uses rm to delete files or directories on the server.",
                "why_attacker_uses_it": "To destroy data, cover tracks, or cause denial of service.",
                "impact": "Data loss, service disruption.",
                "prevention": ["Read-only filesystem.", "Regular backups."]
            },
            {
                "id": "cmdi_powershell",
                "pattern": "POWERSHELL",
                "sub_name": "PowerShell Injection",
                "description": "Attempts to invoke PowerShell for advanced post-exploitation.",
                "why_attacker_uses_it": "To circumvent restricted shells or download payloads on Windows.",
                "impact": "Full system compromise.",
                "prevention": ["Restrict usage of powershell.exe.", "AppLocker policies."]
            },
            {
                "id": "cmdi_windows_cmd",
                "pattern": "CMD.EXE",
                "sub_name": "Windows Command Execution",
                "description": "Invokes cmd.exe to run Windows commands.",
                "why_attacker_uses_it": "To enumerate users, services, or extract data on Windows.",
                "impact": "Windows system compromise.",
                "prevention": ["Restrict cmd.exe access.", "Application whitelisting."]
            },
            {
                "id": "cmdi_common_bin",
                "pattern": "/bin/sh",
                "sub_name": "Direct Shell Invocation",
                "description": "Calls shell binaries directly to spawn a shell.",
                "why_attacker_uses_it": "To bypass constrained environments or spawn a reverse shell.",
                "impact": "Full system takeover.",
                "prevention": ["Run application in chroot/container with minimal binaries."]
            },
            {
                "id": "cmdi_ping",
                "pattern": "; PING ",
                "sub_name": "Network Probe via Ping",
                "description": "Uses ping to test network connectivity from the compromised server.",
                "why_attacker_uses_it": "To verify command execution and map internal network.",
                "impact": "Network reconnaissance, confirms RCE.",
                "prevention": ["Block ICMP from application servers.", "No shell execution."]
            },
            {
                "id": "cmdi_nslookup",
                "pattern": "; NSLOOKUP",
                "sub_name": "DNS Lookup Injection",
                "description": "Uses nslookup/dig to perform DNS queries from the server.",
                "why_attacker_uses_it": "To exfiltrate data via DNS or verify command execution.",
                "impact": "Data exfiltration via DNS, RCE confirmation.",
                "prevention": ["Restrict DNS queries.", "Monitor outbound DNS."]
            },
            {
                "id": "cmdi_chmod",
                "pattern": "; CHMOD ",
                "sub_name": "Permission Modification",
                "description": "Uses chmod to change file permissions for persistence.",
                "why_attacker_uses_it": "To make uploaded webshells executable or set SUID bits.",
                "impact": "Privilege escalation, persistent access.",
                "prevention": ["Read-only filesystem.", "Immutable containers."]
            }
        ]
    },

    "SSRF": {
        "name": "Server-Side Request Forgery",
        "title": "Server-Side Request Forgery (SSRF) Attempt (Test)",
        "marker": "SSRF_TEST",
        "what": "Tries to make the server fetch internal/forbidden network resources.",
        "how": "Typical targets: 127.0.0.1, internal DNS, cloud metadata (169.254.169.254).",
        "description": "Induces the server to make requests to unintended locations (internal network or cloud metadata).",
        "severity": 8,
        "how_demo": "Go to Tools > URL Checker and enter 'http://169.254.169.254/'.",
        "impact": "Cloud metadata theft (AWS keys), scanning internal ports, accessing localhost-only APIs.",
        "prevention": [
            "Validate target URLs against an allow-list of domains.",
            "Block private IP ranges (10.x, 192.168.x, 127.x, 169.254.x).",
            "Disable HTTP redirects on the backend client."
        ],
        "sub_attacks": [
            {
                "id": "ssrf_loopback",
                "pattern": "127.0.0.1",
                "sub_name": "Loopback Access",
                "description": "Targets localhost to access services bound only to the local interface.",
                "why_attacker_uses_it": "To reach admin panels or APIs not exposed to the internet.",
                "impact": "Access to administrative functionality.",
                "prevention": ["Block 127.0.0.0/8 and ::1.", "Don't resolve localhost."]
            },
            {
                "id": "ssrf_all_interfaces",
                "pattern": "0.0.0.0",
                "sub_name": "All-Interfaces Loopback",
                "description": "Targets 0.0.0.0 which often resolves to localhost.",
                "why_attacker_uses_it": "Alternative loopback address that may bypass 127.0.0.1 filters.",
                "impact": "Access to internal services.",
                "prevention": ["Block 0.0.0.0 in URL validation."]
            },
            {
                "id": "ssrf_ipv6_loopback",
                "pattern": "[::1]",
                "sub_name": "IPv6 Loopback",
                "description": "Uses IPv6 loopback address [::1] to bypass IPv4-only filters.",
                "why_attacker_uses_it": "To reach localhost via IPv6 when IPv4 loopback is blocked.",
                "impact": "Access to internal services.",
                "prevention": ["Block IPv6 loopback addresses.", "Validate both IPv4 and IPv6."]
            },
            {
                "id": "ssrf_cloud_metadata",
                "pattern": "169.254.169.254",
                "sub_name": "Cloud Metadata Theft (AWS)",
                "description": "Targets the AWS/generic cloud instance metadata service.",
                "why_attacker_uses_it": "To steal temporary cloud credentials (AWS keys, IAM roles).",
                "impact": "Full cloud account compromise.",
                "prevention": ["Block 169.254.169.254.", "Require IMDSv2 (session tokens)."]
            },
            {
                "id": "ssrf_gcp_metadata",
                "pattern": "metadata.google",
                "sub_name": "GCP Metadata Theft",
                "description": "Targets Google Cloud metadata service for credential theft.",
                "why_attacker_uses_it": "To steal GCP service account tokens.",
                "impact": "Google Cloud project compromise.",
                "prevention": ["Block metadata.google.internal.", "Use Workload Identity."]
            },
            {
                "id": "ssrf_alibaba_metadata",
                "pattern": "100.100.100.200",
                "sub_name": "Alibaba Cloud Metadata",
                "description": "Targets Alibaba Cloud metadata endpoint.",
                "why_attacker_uses_it": "To steal Alibaba Cloud credentials.",
                "impact": "Cloud account compromise.",
                "prevention": ["Block 100.100.100.200."]
            },
            {
                "id": "ssrf_private_class_a",
                "pattern": "10.",
                "sub_name": "Private Network Scan (Class A)",
                "description": "Targets 10.x.x.x private network range.",
                "why_attacker_uses_it": "To discover internal services on the 10.0.0.0/8 network.",
                "impact": "Internal service discovery, lateral movement.",
                "prevention": ["Block RFC1918 ranges in outbound requests."]
            },
            {
                "id": "ssrf_private_class_c",
                "pattern": "192.168.",
                "sub_name": "Private Network Scan (Class C)",
                "description": "Targets 192.168.x.x private network range.",
                "why_attacker_uses_it": "To discover services on common LAN networks.",
                "impact": "Lateral movement within the network.",
                "prevention": ["Block RFC1918 private ranges (10/8, 172.16/12, 192.168/16)."]
            },
            {
                "id": "ssrf_decimal_ip",
                "pattern": "2130706433",
                "sub_name": "Decimal IP Obfuscation",
                "description": "Uses decimal representation of 127.0.0.1 to bypass string-based filters.",
                "why_attacker_uses_it": "Evades simple string matching that checks for '127.0.0.1'.",
                "impact": "Filter bypass, localhost access.",
                "prevention": ["Resolve and validate the actual IP after DNS resolution."]
            },
            {
                "id": "ssrf_hex_ip",
                "pattern": "0x7f000001",
                "sub_name": "Hex IP Obfuscation",
                "description": "Uses hexadecimal representation of 127.0.0.1.",
                "why_attacker_uses_it": "Another encoding trick to bypass IP-based filters.",
                "impact": "Filter bypass, localhost access.",
                "prevention": ["Resolve all IP formats before validation."]
            },
            {
                "id": "ssrf_internal_dns",
                "pattern": ".internal",
                "sub_name": "Internal DNS Targeting",
                "description": "Uses .internal or .local DNS suffixes to reach internal services.",
                "why_attacker_uses_it": "To access services that resolve only on the internal network.",
                "impact": "Internal service access.",
                "prevention": ["Block requests to internal DNS suffixes."]
            }
        ]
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
        "sub_attacks": [
            {
                "id": "upload_webshell_php",
                "pattern": ".php",
                "sub_name": "PHP Webshell Upload",
                "description": "Attempt to upload a PHP file (.php, .php3, .php5, .phtml, .phar) to execute code.",
                "why_attacker_uses_it": "To establish a remote shell on PHP-capable servers.",
                "impact": "Remote Code Execution (RCE).",
                "prevention": ["Disallow extensions (.php, .phtml, .phar).", "Store uploads outside webroot."]
            },
            {
                "id": "upload_webshell_asp",
                "pattern": ".asp",
                "sub_name": "ASP Webshell Upload",
                "description": "Attempt to upload an ASP/ASPX file for code execution on IIS.",
                "why_attacker_uses_it": "Targeting IIS/Windows servers for RCE.",
                "impact": "RCE on Windows.",
                "prevention": ["Disallow extensions (.asp, .aspx, .ascx, .cer)."]
            },
            {
                "id": "upload_webshell_jsp",
                "pattern": ".jsp",
                "sub_name": "JSP Webshell Upload",
                "description": "Attempt to upload a Java Server Page for code execution.",
                "why_attacker_uses_it": "Targeting Java web containers (Tomcat, JBoss, etc.).",
                "impact": "RCE on Java servers.",
                "prevention": ["Disallow extensions (.jsp, .jspx, .war)."]
            },
            {
                "id": "upload_executable",
                "pattern": ".exe",
                "sub_name": "Executable Upload",
                "description": "Attempt to upload a Windows executable binary.",
                "why_attacker_uses_it": "To drop malware, RATs, or tools for later execution.",
                "impact": "Malware infection.",
                "prevention": ["Virus scan uploads.", "Disallow executable extensions."]
            },
            {
                "id": "upload_batch_script",
                "pattern": ".bat",
                "sub_name": "Batch Script Upload",
                "description": "Attempt to upload a Windows batch file (.bat, .cmd).",
                "why_attacker_uses_it": "To execute Windows commands via script files.",
                "impact": "Windows command execution.",
                "prevention": ["Disallow script extensions.", "Scan uploaded files."]
            },
            {
                "id": "upload_powershell",
                "pattern": ".ps1",
                "sub_name": "PowerShell Script Upload",
                "description": "Attempt to upload a PowerShell script.",
                "why_attacker_uses_it": "For advanced post-exploitation on Windows systems.",
                "impact": "Full system compromise.",
                "prevention": ["Disallow .ps1 extension.", "AppLocker policies."]
            },
            {
                "id": "upload_shell_script",
                "pattern": ".sh",
                "sub_name": "Shell Script Upload",
                "description": "Attempt to upload a Unix shell script (.sh, .bash).",
                "why_attacker_uses_it": "To execute system commands on Linux/Unix servers.",
                "impact": "RCE on Unix systems.",
                "prevention": ["Disallow script extensions.", "Don't make uploads executable."]
            },
            {
                "id": "upload_vbs",
                "pattern": ".vbs",
                "sub_name": "VBScript Upload",
                "description": "Attempt to upload a VBScript file.",
                "why_attacker_uses_it": "To run macro-based attacks or droppers on Windows.",
                "impact": "Malware execution.",
                "prevention": ["Disallow .vbs extension.", "Disable WSH on servers."]
            },
            {
                "id": "upload_war",
                "pattern": ".war",
                "sub_name": "Java WAR Archive Upload",
                "description": "Attempt to upload a Java Web Archive for deployment on app servers.",
                "why_attacker_uses_it": "To deploy a full web application (webshell) on Tomcat/JBoss.",
                "impact": "Complete server takeover.",
                "prevention": ["Restrict WAR deployment.", "Authentication on deploy endpoints."]
            },
            {
                "id": "upload_dll",
                "pattern": ".dll",
                "sub_name": "DLL Upload",
                "description": "Attempt to upload a Windows Dynamic Link Library.",
                "why_attacker_uses_it": "For DLL hijacking or to plant backdoor libraries.",
                "impact": "Code execution via DLL loading.",
                "prevention": ["Disallow binary extensions.", "Code signing validation."]
            },
            {
                "id": "upload_htaccess",
                "pattern": ".htaccess",
                "sub_name": "Apache Config Override",
                "description": "Attempt to upload .htaccess to override Apache server configuration.",
                "why_attacker_uses_it": "To enable PHP execution in upload directories or redirect traffic.",
                "impact": "Server configuration takeover, RCE.",
                "prevention": ["Disallow .htaccess uploads.", "Set AllowOverride None."]
            },
            {
                "id": "upload_svg_script",
                "pattern": ".svg",
                "sub_name": "SVG with Embedded Script",
                "description": "Attempt to upload SVG files containing embedded JavaScript.",
                "why_attacker_uses_it": "SVG files can contain <script> tags that execute in browsers.",
                "impact": "Stored XSS, session hijacking.",
                "prevention": ["Sanitize SVG uploads.", "Serve with Content-Disposition: attachment."]
            }
        ]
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
        "severity": 7,
        "sub_attacks": [
            {
                "id": "dos_high_volume",
                "pattern": "DOS",
                "sub_name": "High-Volume Flood",
                "description": "Abnormally high number of requests detected from a single session.",
                "why_attacker_uses_it": "To exhaust server resources and deny service to legitimate users.",
                "impact": "Service unavailability.",
                "prevention": ["Rate limiting (WAF/Gateway).", "Block offending IPs.", "Auto-scaling."]
            }
        ]
    },
}

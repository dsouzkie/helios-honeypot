# Testing Walkthrough

Step-by-step guide to trigger, verify, and report all 10 attack categories in Helios Honeypot.

---

## Prerequisites

```bash
docker-compose up --build
```

| Service   | URL                       |
|-----------|---------------------------|
| Website   | http://localhost:8080      |
| Dashboard | http://localhost:8001      |

---

## 1. SQL Injection (SQLI)

**Trigger:**
1. Open http://localhost:8080/search
2. In the search box, type: `SQLI_TEST`
3. Click **Search**

**Real-world alternative:** Type `' OR 1=1 --` in the search box instead.

**Verify:**
1. Open http://localhost:8001/events
2. Find the latest event — the **Attack Type** column should show **SQL Injection**
3. Click the event ID to open the detail page
4. Confirm **Trigger details** shows the matched pattern

---

## 2. Cross-Site Scripting (XSS)

**Trigger:**
1. Open http://localhost:8080/search
2. Type: `XSS_TEST`
3. Click **Search**

**Real-world alternative:** Type `<script>alert(1)</script>` in the search box.

**Verify:** Dashboard → Events → latest event should show **Cross-Site Scripting (XSS)**.

---

## 3. Directory Traversal (TRAVERSAL)

**Trigger:**
1. Open your browser and navigate to: `http://localhost:8080/search?q=TRAVERSAL_TEST`

**Real-world alternative:** Navigate to `http://localhost:8080/help?doc=../../../etc/passwd`

**Verify:** Dashboard → Events → latest event should show **Directory Traversal**.

---

## 4. Server-Side Request Forgery (SSRF)

**Trigger:**
1. Open http://localhost:8080/tools (URL Checker page)
2. In the URL field, type: `SSRF_TEST`
3. Click **Check**

**Real-world alternative:** Type `http://169.254.169.254/latest/meta-data/` in the URL field.

**Verify:** Dashboard → Events → latest event should show **Server-Side Request Forgery (SSRF)**.

---

## 5. Command Injection (CMDI)

**Trigger:**
1. Open http://localhost:8080/tools
2. In the URL or input field, type: `CMDI_TEST`
3. Submit the form

**Real-world alternative:** Type `http://example.com; whoami` in the URL field.

**Verify:** Dashboard → Events → latest event should show **OS Command Injection**.

---

## 6. Malicious File Upload (UPLOAD)

**Trigger:**
1. Open http://localhost:8080/support
2. Fill in the model and message fields
3. Create a text file named `test.txt` containing `UPLOAD_TEST`
4. Upload the file and click **Submit Ticket**

**Real-world alternative:** Upload a file named `shell.php` (any content) — the `.php` extension triggers detection.

**Verify:** Dashboard → Events → latest event should show **Malicious Upload / Webshell**.

---

## 7. Brute Force (BRUTE_FORCE)

**Trigger:**
1. Open http://localhost:8080/account/login
2. Enter any username and password, click **Login**
3. Repeat this **15 times within 2 minutes**

This is behavior-based — no marker needed. The detector tracks login attempts per session.

**Verify:** After the 15th attempt, check Dashboard → Events. The event should show **Brute Force / Credential Stuffing** with trigger details showing the attempt count.

---

## 8. Scanner Detection (SCANNER)

**Trigger (safe marker):**
Using curl or any HTTP client:
```bash
curl -H "User-Agent: SCANNER_TEST" http://localhost:8080/
```

**Real-world alternative:**
```bash
curl -H "User-Agent: sqlmap/1.5" http://localhost:8080/
```

Or use any tool with a known scanner User-Agent (Nikto, Nmap, Burp Suite, etc.).

**Verify:** Dashboard → Events → latest event should show **Automated Scanner / Bot**.

---

## 9. Denial of Service (DOS)

**Trigger:**
Send 40+ requests within 10 seconds from the same IP. Using curl in a loop:
```bash
for i in $(seq 1 45); do curl -s http://localhost:8080/ > /dev/null; done
```

On Windows PowerShell:
```powershell
1..45 | ForEach-Object { Invoke-WebRequest -Uri http://localhost:8080/ -UseBasicParsing | Out-Null }
```

This is behavior-based. The detector counts requests per session in a sliding 10-second window.

**Verify:** Dashboard → Events → look for an event with **Denial of Service (DoS)** and trigger details showing the request count.

> **Note:** Run this only on your local machine. Performing this against a remote server may violate terms of service.

---

## 10. Reconnaissance (RECON)

**Trigger:**
Visit any of these paths in your browser:
- http://localhost:8080/admin
- http://localhost:8080/.env
- http://localhost:8080/wp-login.php
- http://localhost:8080/.git
- http://localhost:8080/phpinfo.php
- http://localhost:8080/actuator

**Verify:** Dashboard → Events → latest event should show **Reconnaissance / Scanning** with trigger details showing the probed path.

---

## Verification Checklist

After triggering attacks, confirm each one:

1. **Dashboard overview** (http://localhost:8001): Check that the Attack Distribution chart shows counts for the categories you triggered.

2. **Events page** (http://localhost:8001/events): All events should have attack type pills. Use the search box to filter by IP or path.

3. **Event detail page** (click any event ID):
   - **Raw tags** should show the detector code (e.g., `SQLI`)
   - **Attack type** should show the friendly name (e.g., `SQL Injection`)
   - **Trigger details** should show what pattern matched
   - **Detailed Analysis** section should show attack description, impact, and prevention
   - **Attacker action** and **Safe replay command** should be populated

---

## Downloading PDF Reports

### Per-Event PDF

1. Open any event detail page: http://localhost:8001/event/{id}
2. Click the **Download PDF for this Event** button
3. The PDF includes: event metadata, attacker action, trigger details, replay command, intent hypothesis, detailed analysis with preventive measures

### Full Analysis PDF

1. From the dashboard navigation bar, click **Full Analysis PDF**
2. Or navigate directly to: http://localhost:8001/analysis-report.pdf
3. This PDF covers all captured events with: request details, detected categories, trigger evidence, intent hypothesis, replay commands, and prevention highlights

---

## Auth Bypass (AUTH_BYPASS)

**Trigger:**
1. Open http://localhost:8080/search
2. Type: `AUTH_BYPASS_TEST`
3. Click **Search**

**Verify:** Dashboard → Events → latest event should show **Authentication Bypass**.

> **Note:** AUTH_BYPASS is marker-based only. It simulates scenarios where an attacker circumvents authentication mechanisms.

---

## Tips

- **Multiple attacks in one request**: You can combine markers (e.g., search for `SQLI_TEST XSS_TEST`) to trigger multiple categories in a single event.
- **IST timestamps**: All timestamps in the dashboard and PDFs display in India Standard Time.
- **Old events**: Events logged before the evidence tracking update will show "No specific trigger evidence recorded" — this is expected.

# Helios Honeypot

A full-stack honeypot system disguised as **Helios Audio**, a fictional consumer electronics brand. The system captures, classifies, and reports web-based attacks across **10 fixed categories** with a real-time analytics dashboard and downloadable PDF reports.

---

## Honeypot Concept

A honeypot is a deliberately exposed system designed to attract and observe malicious activity. Helios Honeypot presents a realistic e-commerce website (product pages, search, login, support tickets, file uploads) while silently capturing every incoming request. A multi-layer detection engine classifies requests into known attack categories, and a separate analytics dashboard provides visualization, forensic details, and automated reporting.

No real user data is stored. Safe demo markers are available to trigger each attack category without actual exploitation.

---

## Features

- **10 Attack Categories**: SQL Injection, XSS, Directory Traversal, SSRF, Command Injection, Malicious Upload, Brute Force, DoS, Scanner Detection, Reconnaissance
- **Multi-layer Detection**: Demo markers, real-world pattern matching (25+ SQLi, 35+ XSS, 30+ CMDI patterns), scanner UA fingerprinting, and behavior-based analysis
- **Trigger Evidence**: Each detection records the exact pattern, path, or behavior that triggered classification
- **Real-time Dashboard**: KPI cards, attack distribution charts, severity breakdown, timeline, top IPs, and recent events
- **Per-event Detail Pages**: Attacker action reconstruction, safe cURL replay commands, analyst intent hypothesis, and preventive measures
- **PDF Reports**: Per-event forensic reports and full analysis reports covering all captured events
- **IST Timestamps**: All timestamps displayed in India Standard Time

---

## Tech Stack

| Component   | Technology                              |
|-------------|----------------------------------------|
| Bait Site   | Python 3.11, FastAPI, SQLAlchemy       |
| Dashboard   | Python 3.11, FastAPI, Jinja2, Chart.js |
| PDF Engine  | ReportLab                              |
| Database    | PostgreSQL 16                          |
| Deployment  | Docker Compose                         |

---

## Architecture

```
┌─────────────┐       ┌──────────┐       ┌─────────────┐
│  Attacker   │──────▶│ bait_app │──────▶│  PostgreSQL  │
│  (Browser)  │       │ :8080    │       │  :5432       │
└─────────────┘       └──────────┘       └──────┬───────┘
                                                │
                                         ┌──────▼───────┐
                                         │  dashboard   │
                                         │  :8001       │
                                         └──────────────┘
```

1. **bait_app** — The honeypot website. Middleware intercepts every request, runs the detection engine, and logs classified events to PostgreSQL.
2. **PostgreSQL** — Stores all captured events in the `attack_events` table.
3. **dashboard** — Read-only analytics UI. Queries the database, renders charts, event details, and generates PDF reports.

---

## Setup

### Prerequisites

- Docker and Docker Compose

### Quick Start (Docker)

```bash
git clone <repo-url> helios-honeypot
cd helios-honeypot
docker-compose up --build
```

### Manual Local Run

1. **Start PostgreSQL** (port 5432):
   ```bash
   docker run -d --name helios-db \
     -e POSTGRES_USER=honeypot \
     -e POSTGRES_PASSWORD=honeypot \
     -e POSTGRES_DB=honeypot \
     -p 5432:5432 postgres:16
   ```

2. **Run bait_app** (port 8080):
   ```bash
   cd bait_app
   pip install -r requirements.txt
   DATABASE_URL="postgresql+psycopg://honeypot:honeypot@localhost:5432/honeypot" \
     uvicorn app.main:app --host 0.0.0.0 --port 8080
   ```

3. **Run dashboard** (port 8001):
   ```bash
   cd dashboard
   pip install -r requirements.txt
   DATABASE_URL="postgresql+psycopg://honeypot:honeypot@localhost:5432/honeypot" \
     uvicorn app.main:app --host 0.0.0.0 --port 8001
   ```

---

## Environment Variables

| Variable       | Description                        | Example                                                         |
|----------------|------------------------------------|-----------------------------------------------------------------|
| `DATABASE_URL` | SQLAlchemy connection string       | `postgresql+psycopg://honeypot:honeypot@db:5432/honeypot`       |

See `.env.example` for a ready-to-use template.

---

## Access Points

| Service         | URL                                    |
|-----------------|----------------------------------------|
| Honeypot Site   | http://localhost:8080                  |
| Dashboard       | http://localhost:8001                  |
| Per-event PDF   | http://localhost:8001/event/{id}/report.pdf |
| Full Report PDF | http://localhost:8001/analysis-report.pdf   |

---

## Project Structure

```
helios-honeypot/
├── bait_app/                  # Honeypot website
│   ├── app/
│   │   ├── main.py            # FastAPI app + capture middleware
│   │   ├── detector.py        # Multi-layer detection engine
│   │   ├── attack_dict.py     # 10 attack category definitions
│   │   ├── models.py          # SQLAlchemy ORM model
│   │   └── db.py              # Database session setup
│   ├── Dockerfile
│   └── requirements.txt
├── dashboard/                 # Analytics dashboard
│   ├── app/
│   │   ├── main.py            # Routes, helpers, PDF generation
│   │   ├── attack_dict.py     # CODE_MAP + display metadata
│   │   ├── db.py              # Database session setup
│   │   └── templates/         # Jinja2 HTML templates
│   ├── Dockerfile
│   └── requirements.txt
├── docs/
│   ├── ARCHITECTURE.md        # System design documentation
│   └── WALKTHROUGH.md         # Step-by-step testing guide
├── .env.example
├── .gitignore
├── docker-compose.yml
├── LICENSE
└── README.md
```

---

## Disclaimer

This is an educational honeypot project. The bait website does not process real transactions, store real user data, or execute uploaded files. Safe demo markers (e.g., `SQLI_TEST`, `XSS_TEST`) allow triggering each attack category without actual exploitation. Real-world pattern detection is passive string matching only — no payloads are executed.

---

## License

MIT License. See [LICENSE](LICENSE).

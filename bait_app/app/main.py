import time
from typing import Optional

from fastapi import FastAPI, Request, Form, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from sqlalchemy import text

from .db import SessionLocal, engine, Base
from .models import AttackEvent
from .detector import analyze_request, session_key

app = FastAPI(
    title="Helios Audio (Honeypot)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# ------------------ DB startup ------------------
def wait_for_db(max_seconds: int = 60) -> None:
    start = time.time()
    last_err = None
    while time.time() - start < max_seconds:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except Exception as e:
            last_err = e
            time.sleep(2)
    raise RuntimeError(f"Database not ready after {max_seconds}s. Last error: {last_err}")

@app.on_event("startup")
def startup():
    wait_for_db()
    Base.metadata.create_all(bind=engine)

# ------------------ UI wrapper ------------------
BASE = """
<!doctype html><html><head><meta charset="utf-8"/>
<title>{title}</title>
<meta name="viewport" content="width=device-width, initial-scale=1" />
<style>
  body{{font-family:Arial;margin:0;background:#0b1220;color:#e5e7eb}}
  .nav{{display:flex;gap:16px;align-items:center;justify-content:space-between;padding:14px 18px;background:#020617;position:sticky;top:0;z-index:20}}
  .nav a{{color:#7dd3fc;text-decoration:none;font-weight:700}}
  .brand{{font-weight:900;letter-spacing:.7px}}
  .brand span{{color:#38bdf8}}
  .wrap{{max-width:1100px;margin:22px auto;padding:0 16px}}
  .card{{background:#0f172a;border:1px solid #1e293b;border-radius:16px;padding:16px}}
  .grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}}
  .btn{{display:inline-block;background:#38bdf8;color:#020617;padding:10px 12px;border-radius:10px;font-weight:900;text-decoration:none;border:0;cursor:pointer}}
  .btn2{{display:inline-block;background:#1f2937;color:#e5e7eb;padding:10px 12px;border-radius:10px;font-weight:900;text-decoration:none;border:1px solid #334155}}
  .muted{{color:#94a3b8;font-size:13px}}
  input,textarea{{width:100%;padding:10px;border-radius:10px;border:1px solid #1e293b;background:#0b1220;color:#e5e7eb}}
  label{{font-weight:700}}
  hr{{border:0;border-top:1px solid #1e293b;margin:16px 0}}
  .small{{font-size:12px;color:#94a3b8}}
  .row{{display:grid;grid-template-columns:1.2fr .8fr;gap:12px}}
  @media (max-width: 900px){{
    .grid{{grid-template-columns:1fr}}
    .row{{grid-template-columns:1fr}}
  }}
</style></head><body>
<div class="nav">
  <div class="brand">HELIOS <span>AUDIO</span></div>
  <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap;">
    <a href="/">Home</a>
    <a href="/products">Products</a>
    <a href="/pricing">Pricing</a>
    <a href="/support">Support</a>
    <a href="/help">Docs</a>
    <a href="/search">Search</a>
    <a href="/about">About</a>
    <a href="/contact">Contact</a>
    <a href="/account/login">Login</a>
    <a href="/admin">Admin</a>
  </div>
</div>
<div class="wrap">{content}<p class="muted" style="margin-top:16px;">© 2026 Helios Audio Systems</p></div>
</body></html>
"""

def page(title: str, content: str) -> HTMLResponse:
    return HTMLResponse(BASE.format(title=title, content=content))


# ------------------ Honeypot capture middleware ------------------
@app.middleware("http")
async def capture(request: Request, call_next):
    """
    IMPORTANT:
    - Reading request.body() here consumes the stream.
    - To avoid breaking Form()/File() parsing in endpoints,
      we must re-inject the body back into request for downstream handlers.
    """
    body_bytes = await request.body()
    body = body_bytes[:2000].decode(errors="ignore")

    async def receive():
        return {"type": "http.request", "body": body_bytes, "more_body": False}

    request = Request(request.scope, receive)

    client_ip = request.client.host if request.client else "unknown"
    ua = request.headers.get("user-agent", "")
    path = request.url.path
    query = request.url.query or ""
    sk = session_key(client_ip, ua)

    codes, severity, evidence, sub_attacks = analyze_request(
        client_ip or "unknown",
        request.method,
        path,
        query,
        body,
        ua
    )
    # Decide when to log (broad logging for honeypot)
    should_log = bool(codes) or (severity >= 2) or path.startswith(
        ("/admin", "/account", "/search", "/support", "/api", "/tools", "/help")
    )

    if should_log:
        # Embed evidence into headers for dashboard to display
        headers_dict = dict(request.headers)
        if evidence:
            headers_dict["_matched_evidence"] = evidence
        if sub_attacks and sub_attacks["hits"]:
            headers_dict["_sub_attacks"] = sub_attacks

        db = SessionLocal()
        try:
            db.add(AttackEvent(
                source_ip=client_ip,
                method=request.method,
                path=path,
                query=query,
                user_agent=ua,
                headers=headers_dict,
                body_sample=body,
                rule_matches=codes,
                severity=severity,
                session_key=sk
            ))
            db.commit()
        finally:
            db.close()

    return await call_next(request)


# ------------------ Website pages ------------------
@app.get("/", response_class=HTMLResponse)
def home():
    content = """
    <div class="card">
      <h1 style="margin-top:0;">Premium Speakers. Studio-grade sound.</h1>
      <p class="muted">Helios Audio builds wireless speakers for home theaters, studios, and live events.</p>
      <a class="btn" href="/products">Browse Speakers</a>
      <a class="btn2" href="/support" style="margin-left:8px;">Get Support</a>
    </div>

    <div class="grid" style="margin-top:12px;">
      <div class="card"><h3>Nova</h3><p class="muted">Compact bookshelf speakers</p><a class="btn" href="/product/nova">View</a></div>
      <div class="card"><h3>Titan</h3><p class="muted">Floor-standing flagship</p><a class="btn" href="/product/titan">View</a></div>
      <div class="card"><h3>Pulse</h3><p class="muted">Portable party speaker</p><a class="btn" href="/product/pulse">View</a></div>
    </div>

    <div class="card" style="margin-top:12px;">
      <h2 style="margin-top:0;">Why Helios?</h2>
      <div class="grid" style="grid-template-columns:repeat(3,1fr);">
        <div class="card"><b>Clean Sound</b><p class="muted">Low distortion, tuned for clarity.</p></div>
        <div class="card"><b>Wireless Ready</b><p class="muted">Bluetooth + AUX, seamless pairing.</p></div>
        <div class="card"><b>Built to Last</b><p class="muted">Durable enclosure, 2-year warranty.</p></div>
      </div>
    </div>
    """
    return page("Helios Audio – Home", content)

@app.get("/products", response_class=HTMLResponse)
def products():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">Products</h2>
      <p class="muted">Hand-tuned drivers, low distortion, and studio-grade clarity.</p>
    </div>

    <div class="grid" style="margin-top:12px;">
      <div class="card">
        <h3>Nova</h3>
        <p class="muted">Bookshelf • Balanced mids</p>
        <a class="btn" href="/product/nova">Details</a>
      </div>
      <div class="card">
        <h3>Titan</h3>
        <p class="muted">Floor-standing • Deep bass</p>
        <a class="btn" href="/product/titan">Details</a>
      </div>
      <div class="card">
        <h3>Pulse</h3>
        <p class="muted">Portable • Party-ready</p>
        <a class="btn" href="/product/pulse">Details</a>
      </div>
    </div>

    <div class="card" style="margin-top:12px;">
      <h3 style="margin-top:0;">Need help choosing?</h3>
      <p class="muted">Tell us your room size and usage—we’ll recommend the right model.</p>
      <a class="btn2" href="/support">Talk to Support</a>
    </div>
    """
    return page("Helios Audio – Products", content)

@app.get("/product/{sku}", response_class=HTMLResponse)
def product_detail(sku: str):
    sku = sku.lower()
    name = {"nova": "Nova", "titan": "Titan", "pulse": "Pulse"}.get(sku, "Series")
    desc = {
        "nova": "Compact bookshelf speakers tuned for clarity in small-to-medium rooms.",
        "titan": "Floor-standing flagship engineered for powerful lows and wide soundstage.",
        "pulse": "Portable party speaker with punchy sound and long battery life.",
    }.get(sku, "Premium Helios Audio speakers.")

    specs = {
        "nova": ["2-way driver", "Bluetooth 5.x", "AUX input", "Ideal for desktop/study"],
        "titan": ["3-way driver", "Room-filling bass", "Bluetooth + Optical", "Ideal for home theater"],
        "pulse": ["Portable build", "Battery powered", "USB-C charging", "Ideal for outdoors/events"],
    }.get(sku, ["Wireless + AUX", "2-year warranty", "Free setup guide"])

    specs_html = "".join(f"<li>{s}</li>" for s in specs)

    content = f"""
    <div class="row">
      <div class="card">
        <h2 style="margin-top:0;">Helios {name}</h2>
        <p class="muted">{desc}</p>
        <hr>
        <b>Key specs</b>
        <ul>{specs_html}</ul>
        <a class="btn" href="/pricing">See Pricing</a>
        <a class="btn2" href="/support" style="margin-left:8px;">Get Support</a>
      </div>
      <div class="card">
        <h3 style="margin-top:0;">Warranty & Returns</h3>
        <p class="muted">2-year warranty. Easy replacement for manufacturing defects.</p>
        <hr>
        <h3 style="margin-top:0;">Setup guide</h3>
        <p class="muted">Download the manual and quick-start checklist.</p>
        <a class="btn2" href="/help">Open Docs</a>
      </div>
    </div>
    """
    return page(f"Helios Audio – {name}", content)

@app.get("/pricing", response_class=HTMLResponse)
def pricing():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">Pricing</h2>
      <p class="muted">Simple pricing with warranty and support access included.</p>
    </div>

    <div class="grid" style="margin-top:12px;">
      <div class="card">
        <h3>Starter</h3><p class="muted">Nova Pair</p>
        <h2>₹24,999</h2>
        <p class="small">Great for desk & study setups.</p>
        <a class="btn" href="/account/login">Buy</a>
      </div>
      <div class="card">
        <h3>Pro</h3><p class="muted">Titan Pair</p>
        <h2>₹69,999</h2>
        <p class="small">Best for home theater.</p>
        <a class="btn" href="/account/login">Buy</a>
      </div>
      <div class="card">
        <h3>Go</h3><p class="muted">Pulse</p>
        <h2>₹14,999</h2>
        <p class="small">Portable for parties & outdoors.</p>
        <a class="btn" href="/account/login">Buy</a>
      </div>
    </div>

    <div class="card" style="margin-top:12px;">
      <h3 style="margin-top:0;">What’s included</h3>
      <ul>
        <li>Fast delivery</li>
        <li>Warranty registration</li>
        <li>Support ticket access</li>
        <li>Setup guides (Docs)</li>
      </ul>
    </div>
    """
    return page("Helios Audio – Pricing", content)

@app.get("/about", response_class=HTMLResponse)
def about():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">About Helios</h2>
      <p class="muted">We design speakers with studio-grade tuning and modern wireless features.</p>
      <p class="muted">This portal is used for product support, documentation, and customer services.</p>
    </div>
    """
    return page("Helios Audio – About", content)

@app.get("/contact", response_class=HTMLResponse)
def contact():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">Contact</h2>
      <p class="muted">Email: support@helios-audio.example</p>
      <p class="muted">Phone: +91-80-0000-0000</p>
      <hr>
      <h3 style="margin-top:0;">Business hours</h3>
      <p class="muted">Mon–Sat, 9:00 AM – 6:00 PM</p>
      <a class="btn2" href="/support">Open a support ticket</a>
    </div>
    """
    return page("Helios Audio – Contact", content)

@app.get("/help", response_class=HTMLResponse)
def help_docs():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">Documentation</h2>
      <p class="muted">Setup guides, manuals and firmware notes.</p>
      <hr>
      <div class="grid">
        <div class="card">
          <h3 style="margin-top:0;">Setup Manual</h3>
          <p class="muted">Download the quick-start manual for your speaker model.</p>
          <a class="btn2" href="/tools/manual-download">Download manual</a>
        </div>
        <div class="card">
          <h3 style="margin-top:0;">Firmware</h3>
          <p class="muted">Preview firmware link before updating.</p>
          <a class="btn2" href="/tools/url-preview">Preview firmware URL</a>
        </div>
        <div class="card">
          <h3 style="margin-top:0;">Troubleshooting</h3>
          <p class="muted">Search common fixes and support articles.</p>
          <a class="btn2" href="/search">Search articles</a>
        </div>
      </div>
      <p class="small" style="margin-top:12px;">Tip: For help with repairs/warranty, use the Support page.</p>
    </div>
    """
    return page("Helios Audio – Docs", content)

@app.get("/search", response_class=HTMLResponse)
def search(q: str = ""):
    content = f"""
    <div class="card">
      <h2 style="margin-top:0;">Search</h2>
      <p class="muted">Search our support articles.</p>
      <form method="get">
        <label>Query</label>
        <input name="q" value="{q}">
        <button class="btn" style="margin-top:10px;">Search</button>
      </form>
      <hr>
      <p class="muted">No results found.</p>
    </div>
    """
    return page("Helios Audio – Search", content)

@app.get("/account/login", response_class=HTMLResponse)
def login():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">Customer Login</h2>
      <form method="post">
        <label>Email</label>
        <input name="u" placeholder="name@example.com">
        <label style="margin-top:10px;">Password</label>
        <input type="password" name="p" placeholder="••••••••">
        <button class="btn" style="margin-top:12px;">Login</button>
      </form>
      <p class="small">If you forgot your password, contact support.</p>
    </div>
    """
    return page("Helios Audio – Login", content)

@app.post("/account/login")
def login_post(u: str = Form(""), p: str = Form("")):
    return RedirectResponse("/account/login", status_code=303)

@app.get("/support", response_class=HTMLResponse)
def support():
    content = """
    <div class="card">
      <h2 style="margin-top:0;">Support Ticket</h2>
      <p class="muted">Tell us your issue and upload logs if needed.</p>
      <form method="post" enctype="multipart/form-data">
        <label>Device Model</label>
        <input name="model" placeholder="Nova / Titan / Pulse">

        <label style="margin-top:10px;">Issue</label>
        <textarea name="message" rows="5" placeholder="Describe the issue..."></textarea>

        <label style="margin-top:10px;">Attach log file</label>
        <input type="file" name="upload">

        <button class="btn" style="margin-top:12px;">Submit Ticket</button>
      </form>
      <p class="small">We typically respond within 24–48 hours.</p>
    </div>
    """
    return page("Helios Audio – Support", content)

@app.post("/support")
async def support_post(
    model: str = Form(""),
    message: str = Form(""),
    upload: Optional[UploadFile] = File(default=None),
):
    return RedirectResponse("/support", status_code=303)

@app.get("/tools/url-preview", response_class=HTMLResponse)
def url_preview(url: str = ""):
    content = f"""
    <div class="card">
      <h2 style="margin-top:0;">Firmware URL Preview</h2>
      <p class="muted">Preview a firmware link before updating.</p>
      <form method="get">
        <label>Firmware URL</label>
        <input name="url" value="{url}" placeholder="https://example.com/fw.bin">
        <button class="btn" style="margin-top:10px;">Preview</button>
      </form>
      <p class="small">Preview only — updates happen via official app.</p>
    </div>
    """
    return page("Helios Audio – URL Preview", content)

@app.get("/tools/manual-download", response_class=HTMLResponse)
def manual_download(file: str = ""):
    content = f"""
    <div class="card">
      <h2 style="margin-top:0;">Download Manual</h2>
      <p class="muted">Enter manual code to download.</p>
      <form method="get">
        <label>Manual Code</label>
        <input name="file" value="{file}" placeholder="nova-manual">
        <button class="btn" style="margin-top:10px;">Download</button>
      </form>
      <p class="small">Manual codes are provided in the product packaging.</p>
    </div>
    """
    return page("Helios Audio – Manual Download", content)

@app.get("/admin", response_class=HTMLResponse)
def admin():
    return HTMLResponse("Unauthorized", status_code=401)

@app.get("/.env", response_class=HTMLResponse)
def env_file():
    return HTMLResponse("Not Found", status_code=404)

@app.get("/wp-login.php", response_class=HTMLResponse)
def wp_login():
    return HTMLResponse("Not Found", status_code=404)

@app.post("/api/login")
def api_login(payload: dict | None = None):
    return JSONResponse({"ok": False, "message": "Invalid credentials"}, status_code=401)

@app.get("/api/status")
def api_status():
    return {"service": "helios-audio", "status": "ok", "ts": int(time.time())}

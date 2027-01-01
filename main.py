import os, re, csv, io, time, hmac, hashlib, secrets, logging, threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, ForeignKey, func, inspect, text, update as sql_update
from sqlalchemy.orm import declarative_base, Session
from sqlalchemy.exc import IntegrityError

load_dotenv(Path(__file__).with_name(".env"))
import email_service  # after load_dotenv so it sees .env
# Name the installed driver: SQLAlchemy 2.1 would otherwise expect psycopg 3 for postgresql:// URLs.
engine = create_engine(re.sub(r"^postgres(ql)?://", "postgresql+psycopg2://",
                              os.getenv("DATABASE_URL", "sqlite:///./experts.db")))
Base = declarative_base()
now = lambda: datetime.now(timezone.utc).replace(tzinfo=None)
log = logging.getLogger("uvicorn.error")  # appears in the server and Render logs
IST = timezone(timedelta(hours=5, minutes=30))
contact_lock = threading.Lock()  # one duplicate check + save at a time


class Lead(Base):
    __tablename__ = "leads"

    id = Column(Integer, primary_key=True)
    created = Column(DateTime, default=now)

    full_name = Column(String(80), nullable=False)
    email = Column(String(200), nullable=False)
    phone = Column(String(40), default="")
    service = Column(String(80), nullable=False)
    description = Column(Text, nullable=False)

    status = Column(String(30), default="New")
    email_status = Column(String(200), default="pending")

class LeadActivity(Base):
    __tablename__ = "lead_activity"
    id = Column(Integer, primary_key=True)
    lead_id = Column(Integer, ForeignKey("leads.id"), nullable=False, index=True)
    from_status = Column(String(30), nullable=False)
    to_status = Column(String(30), nullable=False)
    note = Column(Text, nullable=False)
    created = Column(DateTime, default=now, nullable=False)

class Visit(Base):
    __tablename__ = "visits"
    id = Column(Integer, primary_key=True); created = Column(DateTime, default=now)
    visitor = Column(String(64)); path = Column(String(200)); referrer = Column(String(300)); device = Column(String(20))
class Admin(Base):
    __tablename__ = "admins"
    id = Column(Integer, primary_key=True); username = Column(String(60), unique=True); password = Column(String(200))
class Login(Base):
    __tablename__ = "logins"
    token = Column(String(64), primary_key=True); expires = Column(DateTime)
    admin_id = Column(Integer, index=True)  # owner, so one admin's sessions can be revoked
def upgrade_old_leads():
    """Moves enquiries from the earlier first/last name table into the new one."""
    insp = inspect(engine)
    if not insp.has_table("leads") or "full_name" in [c["name"] for c in insp.get_columns("leads")]:
        return
    with engine.begin() as con:
        con.execute(text("ALTER TABLE leads RENAME TO leads_old"))
        if engine.dialect.name == "postgresql":  # free the primary key name
            con.execute(text("ALTER TABLE leads_old RENAME CONSTRAINT leads_pkey TO leads_old_pkey"))
        Lead.__table__.create(con)
        cols = "created, full_name, email, phone, service, description, status, email_status"
        con.execute(text(f"INSERT INTO leads (id, {cols}) SELECT id, created, "
            "first_name || ' ' || last_name, email, phone, service, description, status, email_status FROM leads_old"))
        if engine.dialect.name == "postgresql":
            con.execute(text("SELECT setval(pg_get_serial_sequence('leads','id'), COALESCE(max(id),1)) FROM leads"))

def upgrade_logins():
    """Adds logins.admin_id to an existing database. Older sessions must sign in again."""
    if "admin_id" in [c["name"] for c in inspect(engine).get_columns("logins")]:
        return
    with engine.begin() as con:
        con.execute(text("ALTER TABLE logins ADD COLUMN admin_id INTEGER"))
        con.execute(text("CREATE INDEX IF NOT EXISTS ix_logins_admin_id ON logins (admin_id)"))

upgrade_old_leads()
Base.metadata.create_all(engine)
upgrade_logins()

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 600_000).hex()

def bootstrap_admin():
    username = os.getenv("ADMIN_USERNAME")
    password = os.getenv("ADMIN_PASSWORD")
    reset_password = os.getenv("ADMIN_RESET_PASSWORD") == "1"
    if not username and not password:
        if reset_password:
            raise RuntimeError("Set ADMIN_USERNAME and ADMIN_PASSWORD when ADMIN_RESET_PASSWORD=1.")
        return
    if not username or not password:
        raise RuntimeError("Set both ADMIN_USERNAME and ADMIN_PASSWORD to create the initial admin.")
    username = username.strip()
    if not username or len(username) > 60:
        raise RuntimeError("ADMIN_USERNAME must be between 1 and 60 characters.")
    if not 10 <= len(password) <= 200:
        raise RuntimeError("ADMIN_PASSWORD must be between 10 and 200 characters.")

    with Session(engine) as s:
        admin = s.query(Admin).filter_by(username=username).first()
        if s.query(Admin.id).first():
            if reset_password:
                if not admin:
                    raise RuntimeError("ADMIN_USERNAME must match the existing account to reset its password.")
                admin.password = hash_pw(password)
                s.query(Login).delete()
                s.commit()
                log.warning("Admin password reset; remove ADMIN_RESET_PASSWORD from the environment now.")
            return
        s.add(Admin(username=username, password=hash_pw(password)))
        s.commit()
        log.info("Created the initial admin account from environment settings.")

bootstrap_admin()

def db():
    with Session(engine) as s:
        yield s

hits = {}
def limit(req, key, n, secs=600):
    k = (key, req.client.host); t = time.time()
    hits[k] = [x for x in hits.get(k, []) if t - x < secs]
    if len(hits[k]) >= n: raise HTTPException(429, "Too many attempts. Please try later.")
    hits[k].append(t)


NOTIFY_DEFAULT = "expertsscoder@gmail.com"

def notify_address():
    return os.getenv("NOTIFY_EMAIL") or NOTIFY_DEFAULT

if email_service.missing_settings():
    log.warning("Email is OFF. Missing: %s", ", ".join(email_service.missing_settings()))


def notify_new_lead(lead_id):
    """Emails the business (never the customer) once for a saved enquiry."""
    try:
        with Session(engine) as session:
            # Claim the enquiry first, so it can only ever be emailed once.
            claimed = session.execute(
                sql_update(Lead)
                .where(Lead.id == lead_id, Lead.email_status == "pending")
                .values(email_status="owner: sending")
            ).rowcount
            session.commit()
            if not claimed:
                return

            lead = session.get(Lead, lead_id)
            submitted = lead.created.replace(tzinfo=timezone.utc).astimezone(IST)

            body = f"""NEW PROJECT ENQUIRY - EXPERTS CODER

Enquiry ID: EC-{lead.id:05d}
Submitted: {submitted:%d %b %Y, %I:%M %p} IST

Full Name: {lead.full_name}
Email Address: {lead.email}
Phone Number: {lead.phone or 'Not provided'}
Service Required: {lead.service}

Project Details:
{lead.description or 'Not provided'}
"""

            try:
                email_service.send_email(
                    notify_address(),
                    "New Project Enquiry – Experts Coder",
                    body,
                    reply_to=lead.email,
                    idempotency_key=f"lead-{lead.id}-{int(lead.created.timestamp())}",
                )
                lead.email_status = "owner: sent"
                log.info("Notification sent for enquiry EC-%05d", lead.id)
            except email_service.EmailError as error:
                lead.email_status = f"owner: failed ({error})"[:200]
                log.error("Email failed for enquiry EC-%05d: %s", lead.id, error)

            session.commit()
    except Exception:
        log.exception("Notification task failed for enquiry id %s", lead_id)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

@app.exception_handler(RequestValidationError)
async def safe_validation_error(request: Request, exc: RequestValidationError):
    # FastAPI's default reply echoes the input, which can include passwords and secret keys.
    return JSONResponse(status_code=422, content={"detail": [
        {"loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()]})

COOKIE_SECURE = os.getenv("COOKIE_SECURE") == "1"
frontend_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv("FRONTEND_ORIGINS", "https://frontend-2-tkli.onrender.com").split(",")
    if origin.strip()
]
if "*" in frontend_origins:
    raise RuntimeError("FRONTEND_ORIGINS cannot be '*' because admin requests use cookies.")
if not COOKIE_SECURE:  # local development through the Vite proxy
    frontend_origins += ["http://localhost:5173", "http://127.0.0.1:5173"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=frontend_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)


class Contact(BaseModel):
    full_name: str = Field(min_length=1, max_length=80)
    email: EmailStr
    phone: str = Field("", max_length=40)
    service: str = Field(min_length=1, max_length=80)
    description: str = ""

    website: str = ""  # Honeypot spam protection

    @field_validator("description")
    @classmethod
    def limit_description_words(cls, value):
        if len(value.split()) > 1000:
            raise ValueError("Project details must be 1000 words or fewer.")
        return value



@app.post("/api/contact")
def contact(
    c: Contact,
    req: Request,
    bg: BackgroundTasks,
    s: Session = Depends(db)
):
    limit(req, "contact", 5)

    if c.website:
        return {"ok": True}

    with contact_lock:
        dup = s.query(Lead).filter(
            Lead.email == c.email,
            Lead.description == c.description,
            Lead.service == c.service,
            Lead.created > now() - timedelta(minutes=10)
        ).first()

        if not dup:
            lead_data = c.model_dump(exclude={"website"})
            l = Lead(**lead_data)

            s.add(l)
            s.commit()
            s.refresh(l)

            bg.add_task(notify_new_lead, l.id)

    return {"ok": True, "message": "Your enquiry has been received."}


class Hit(BaseModel):
    visitor: str = Field(max_length=64)
    path: str = Field(max_length=200)
    referrer: str = Field("", max_length=300)

@app.post("/api/visit")
def visit(h: Hit, req: Request, s: Session = Depends(db)):
    limit(req, "visit", 100)
    device = "Mobile" if "Mobi" in req.headers.get("user-agent", "") else "Desktop"
    s.add(Visit(**h.model_dump(), device=device)); s.commit()
    return {"ok": True}

class Creds(BaseModel):
    username: str
    password: str = Field(max_length=200)

def check_origin(req: Request):
    """Browsers always send Origin on cross-site POST/PATCH; Postman sends none."""
    origin = req.headers.get("origin")
    if origin and origin not in frontend_origins and urlsplit(origin).netloc != req.headers.get("host"):
        raise HTTPException(403, "This origin is not allowed.")

def csrf_for(token):
    return hashlib.sha256(("csrf:" + token).encode()).hexdigest()

def cookie_settings():
    # Netlify and Render are different sites, so production needs SameSite=None + Secure.
    return {"httponly": True, "secure": COOKIE_SECURE, "samesite": "none" if COOKIE_SECURE else "lax", "path": "/"}

def password_matches(password, stored):
    return hmac.compare_digest(hash_pw(password, stored.split("$")[0]), stored)

@app.post("/api/admin/login")
def login(c: Creds, req: Request, res: Response, s: Session = Depends(db)):
    check_origin(req)
    limit(req, "login", 5)
    a = s.query(Admin).filter_by(username=c.username).first()
    if not a or not password_matches(c.password, a.password):
        raise HTTPException(401, "Wrong username or password.")
    token = secrets.token_hex(32)
    s.query(Login).filter(Login.expires < now()).delete()
    s.add(Login(token=token, admin_id=a.id, expires=now() + timedelta(hours=8))); s.commit()
    res.set_cookie("ec_session", token, max_age=28800, **cookie_settings())
    return {"ok": True, "csrf_token": csrf_for(token)}

def admin(req: Request, s: Session = Depends(db)):
    token = req.cookies.get("ec_session", "")
    l = s.get(Login, token)
    if not l or l.expires < now() or l.admin_id is None or not s.get(Admin, l.admin_id):
        raise HTTPException(401, "Please sign in.")
    if req.method not in ("GET", "HEAD", "OPTIONS"):
        check_origin(req)
        sent = req.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent.encode(), csrf_for(token).encode()):
            raise HTTPException(403, "Security token missing or invalid. Refresh the page and try again.")
    return s

@app.post("/api/admin/logout")
def logout(req: Request, res: Response, s: Session = Depends(admin)):
    s.query(Login).filter_by(token=req.cookies["ec_session"]).delete(); s.commit()
    res.delete_cookie("ec_session", **cookie_settings()); return {"ok": True}


USERNAME_RULE = re.compile(r"[A-Za-z0-9_.@-]{3,60}")

def valid_password(value):
    if not value.strip():
        raise ValueError("Password cannot be blank.")
    return value

class NewAdmin(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(min_length=10, max_length=200)
    _password = field_validator("password")(valid_password)

    @field_validator("username")
    @classmethod
    def valid_username(cls, value):
        value = value.strip()
        if not USERNAME_RULE.fullmatch(value):
            raise ValueError("Username must be 3-60 characters: letters, numbers, _ . @ -")
        return value

class SetupAdmin(NewAdmin):
    setup_key: str = Field(max_length=200)

class PasswordChange(BaseModel):
    current_password: str = Field(max_length=200)
    new_password: str = Field(min_length=10, max_length=200)
    _password = field_validator("new_password")(valid_password)

class Recovery(BaseModel):
    username: str = Field(max_length=100)
    recovery_key: str = Field(max_length=200)
    new_password: str = Field(min_length=10, max_length=200)
    _password = field_validator("new_password")(valid_password)

MIN_KEY_LENGTH = 32

def check_secret(env_name, provided):
    expected = os.getenv(env_name, "")
    if len(expected) < MIN_KEY_LENGTH:
        log.warning("%s is unset or shorter than %d characters; endpoint disabled.", env_name, MIN_KEY_LENGTH)
        raise HTTPException(503, "This feature is not configured on the server.")
    if not hmac.compare_digest(provided.encode(), expected.encode()):
        raise HTTPException(401, "Not authorised.")

def add_admin(s, username, password):
    if s.query(Admin).filter(func.lower(Admin.username) == username.lower()).first():
        raise HTTPException(409, "That username already exists.")
    s.add(Admin(username=username, password=hash_pw(password)))
    try:
        s.commit()
    except IntegrityError:
        s.rollback()
        raise HTTPException(409, "That username already exists.")
    log.info("Administrator account created.")
    return {"ok": True, "username": username}

setup_lock = threading.Lock()

@app.post("/api/admin/setup", status_code=201)
def setup_admin(b: SetupAdmin, req: Request, s: Session = Depends(db)):
    check_origin(req)
    limit(req, "setup", 5)
    check_secret("ADMIN_SETUP_KEY", b.setup_key)
    with setup_lock:
        if engine.dialect.name == "postgresql":  # also blocks a second server instance
            s.execute(text("SELECT pg_advisory_xact_lock(727001)"))
        if s.query(Admin.id).first():
            raise HTTPException(403, "Setup is already complete.")
        return add_admin(s, b.username, b.password)

@app.post("/api/admin/users", status_code=201)
def create_admin_user(b: NewAdmin, s: Session = Depends(admin)):
    return add_admin(s, b.username, b.password)

@app.post("/api/admin/password")
def change_password(b: PasswordChange, req: Request, res: Response, s: Session = Depends(admin)):
    limit(req, "password", 5)
    a = s.get(Admin, s.get(Login, req.cookies["ec_session"]).admin_id)
    if not password_matches(b.current_password, a.password):
        raise HTTPException(400, "Current password is incorrect.")
    if b.new_password == b.current_password:
        raise HTTPException(422, "New password must be different from the current one.")
    a.password = hash_pw(b.new_password)
    s.query(Login).filter_by(admin_id=a.id).delete()
    s.commit()
    res.delete_cookie("ec_session", **cookie_settings())
    return {"ok": True, "message": "Password changed. Please sign in again."}

@app.post("/api/admin/recovery")
def recover_password(b: Recovery, req: Request, s: Session = Depends(db)):
    check_origin(req)
    limit(req, "recovery", 5)
    check_secret("ADMIN_RECOVERY_KEY", b.recovery_key)
    a = s.query(Admin).filter_by(username=b.username.strip()).first()
    if not a:
        raise HTTPException(400, "Password recovery failed.")
    a.password = hash_pw(b.new_password)
    s.query(Login).filter_by(admin_id=a.id).delete()
    s.commit()
    log.warning("An administrator password was reset with the recovery key.")
    return {"ok": True, "message": "Password reset. Please sign in."}

@app.post("/api/admin/test-email")
def test_email(req: Request, s: Session = Depends(admin)):
    limit(req, "test-email", 5)
    try:
        email_service.send_email(notify_address(), "Experts Coder test email", "Email notifications are working.")
    except email_service.EmailError as error:
        log.error("Test email failed: %s", error)
        raise HTTPException(502, f"Email delivery failed: {error}. Check the Resend settings and logs.")
    return {"ok": True, "message": "Resend accepted the test email.", "to": notify_address()}

row = lambda o: {c.name: getattr(o, c.name) for c in o.__table__.columns}

@app.get("/api/admin/data")
def data(req: Request, start: Optional[datetime] = None, end: Optional[datetime] = None, s: Session = Depends(admin)):
    if (start is None) != (end is None):
        raise HTTPException(422, "Provide both start and end times for a date filter.")
    lead_query = s.query(Lead)
    if start is not None and end is not None:
        if start.tzinfo is None or end.tzinfo is None:
            raise HTTPException(422, "Date filter boundaries must include a timezone.")
        start_utc = start.astimezone(timezone.utc).replace(tzinfo=None)
        end_utc = end.astimezone(timezone.utc).replace(tzinfo=None)
        if end_utc <= start_utc:
            raise HTTPException(422, "Date filter end must be after its start.")
        lead_query = lead_query.filter(Lead.created >= start_utc, Lead.created < end_utc)
    unique = s.query(func.count(func.distinct(Visit.visitor))).scalar()
    leads = s.query(Lead).count()
    return {"csrf_token": csrf_for(req.cookies["ec_session"]), "views": s.query(Visit).count(), "unique": unique, "total": leads,
            "new": s.query(Lead).filter_by(status="New").count(),
            "leads": [row(x) for x in lead_query.order_by(Lead.id.desc()).limit(200)],
            "visits": [row(x) for x in s.query(Visit).order_by(Visit.id.desc()).limit(100)]}

class StatusUpdate(BaseModel):
    status: str = Field(min_length=1, max_length=30)
    remark: str = Field(min_length=1, max_length=1000)

    @field_validator("remark")
    @classmethod
    def validate_remark(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Add a remark before saving the status update.")
        return value

@app.patch("/api/admin/leads/{i}")
def update(i: int, b: StatusUpdate, s: Session = Depends(admin)):
    l = s.get(Lead, i)
    if not l: raise HTTPException(404, "Not found")
    if b.status not in {"New", "Contacted", "In Discussion", "Proposal Sent", "Converted", "Rejected", "Archived"}:
        raise HTTPException(422, "Choose a valid enquiry status.")
    s.add(LeadActivity(
        lead_id=i,
        from_status=l.status,
        to_status=b.status,
        note=b.remark,
    ))
    l.status = b.status
    s.commit()
    return {"ok": True}

@app.get("/api/admin/leads/{i}/activity")
def lead_activity(i: int, s: Session = Depends(admin)):
    if not s.get(Lead, i):
        raise HTTPException(404, "Not found")
    return [
        row(activity)
        for activity in s.query(LeadActivity)
        .filter_by(lead_id=i)
        .order_by(LeadActivity.id.desc())
        .limit(100)
    ]

@app.get("/api/admin/export")
def export(s: Session = Depends(admin)):
    out = io.StringIO(); w = csv.writer(out); cols = [c.name for c in Lead.__table__.columns]
    w.writerow(cols)
    for l in s.query(Lead):
        vals = [str(getattr(l, c) or "") for c in cols]
        w.writerow(["'" + v if v[:1] in "=+-@" else v for v in vals])  # stop Excel formulas
    return Response(out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=leads.csv"})

# Production: serves the built React site (npm run build)
DIST = (Path(__file__).parent.parent / "frontend" / "dist").resolve()
@app.get("/{path:path}")
def site(path: str):
    if path.startswith("api/") or not DIST.exists(): raise HTTPException(404)
    f = (DIST / path).resolve()
    return FileResponse(f if f.is_file() and f.is_relative_to(DIST) else DIST / "index.html")
import os, csv, io, time, hmac, hashlib, secrets, smtplib, ssl, logging, threading
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime, ForeignKey, func, inspect, text, update as sql_update
from sqlalchemy.orm import declarative_base, Session

load_dotenv(Path(__file__).with_name(".env"))
engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///./experts.db"))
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

upgrade_old_leads()
Base.metadata.create_all(engine)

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


def missing_email_settings():
    required = ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD")
    return [key for key in required if not os.getenv(key)]


if missing_email_settings():
    print("WARNING: email is OFF. Run: python setup_email.py")


def send_email(to, subject, body, reply_to=None):
    message = EmailMessage()
    message["From"] = os.environ["SMTP_USER"]
    message["To"] = to
    message["Subject"] = " ".join(subject.split())
    if reply_to:
        message["Reply-To"] = reply_to
    message.set_content(body)

    with smtplib.SMTP(
        os.environ["SMTP_HOST"],
        int(os.getenv("SMTP_PORT", "587")),
        timeout=20,
    ) as smtp:
        smtp.starttls(context=ssl.create_default_context())  # verifies Gmail's certificate
        # Google shows App Passwords with spaces; strip them.
        smtp.login(os.environ["SMTP_USER"], "".join(os.environ["SMTP_PASSWORD"].split()))
        smtp.send_message(message)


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
                missing = missing_email_settings()
                if missing:
                    raise ValueError(f"Missing email settings: {', '.join(missing)}")

                send_email(
                    os.getenv("NOTIFY_EMAIL") or "expertsscoder@gmail.com",
                    f"New Project Enquiry EC-{lead.id:05d} - {lead.full_name}",
                    body,
                    reply_to=lead.email,
                )
                lead.email_status = "owner: sent"
                log.info("Notification sent for enquiry EC-%05d", lead.id)
            except Exception as error:
                lead.email_status = f"owner: failed ({type(error).__name__})"
                log.exception("Email failed for enquiry EC-%05d", lead.id)

            session.commit()
    except Exception:
        log.exception("Notification task failed for enquiry id %s", lead_id)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
frontend_origins = [
    origin.strip()
    for origin in os.getenv("FRONTEND_ORIGINS", "https://frontend-2-tkli.onrender.com").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=frontend_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type"],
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

    return {"ok": True}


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

@app.post("/api/admin/login")
def login(c: Creds, req: Request, res: Response, s: Session = Depends(db)):
    limit(req, "login", 5)
    a = s.query(Admin).filter_by(username=c.username).first()
    if not a or not hmac.compare_digest(hash_pw(c.password, a.password.split("$")[0]), a.password):
        raise HTTPException(401, "Wrong username or password.")
    token = secrets.token_hex(32)
    s.add(Login(token=token, expires=now() + timedelta(hours=8))); s.commit()
    res.set_cookie("ec_session", token, httponly=True, samesite="strict",
                   secure=os.getenv("COOKIE_SECURE") == "1", max_age=28800)
    return {"ok": True}

def admin(req: Request, s: Session = Depends(db)):
    l = s.get(Login, req.cookies.get("ec_session", ""))
    if not l or l.expires < now(): raise HTTPException(401, "Please sign in.")
    return s

@app.post("/api/admin/logout")
def logout(req: Request, res: Response, s: Session = Depends(admin)):
    s.query(Login).filter_by(token=req.cookies["ec_session"]).delete(); s.commit()
    res.delete_cookie("ec_session"); return {"ok": True}

row = lambda o: {c.name: getattr(o, c.name) for c in o.__table__.columns}

@app.get("/api/admin/data")
def data(start: Optional[datetime] = None, end: Optional[datetime] = None, s: Session = Depends(admin)):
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
    return {"views": s.query(Visit).count(), "unique": unique, "total": leads,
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
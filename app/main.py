import asyncio
import hashlib
import ipaddress
import os
import secrets
import socket
import ssl
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    create_engine,
    desc,
)
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker

# ---------------------------------------------------------------------------
# Namespace & Runtime Configuration (Injected by Kubernetes Downward API / Env)
# ---------------------------------------------------------------------------
TENANT_NAMESPACE = os.getenv(
    "TENANT_NAMESPACE",
    os.getenv("POD_NAMESPACE", "tenant-default"),
).strip().lower()

DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///./{TENANT_NAMESPACE}.db")
DEFAULT_MONITOR_QUOTA = int(os.getenv("DEFAULT_MONITOR_QUOTA", "10"))
MAX_CONCURRENT_PROBES = int(os.getenv("MAX_CONCURRENT_PROBES", "3"))

# Namespace-scoped API key hash (pass NS_API_KEY_HASH in K8s Secret or use runtime bootstrap)
CONFIGURED_KEY_HASH = os.getenv("NS_API_KEY_HASH", "").strip()

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]


# ---------------------------------------------------------------------------
# Database Models (Strictly Scoped by Kubernetes Namespace)
# ---------------------------------------------------------------------------
class NamespaceCredential(Base):
    __tablename__ = "namespace_credentials"

    id = Column(Integer, primary_key=True, index=True)
    namespace = Column(String(63), unique=True, index=True, nullable=False)
    key_hash = Column(String(64), nullable=False)
    max_monitors = Column(Integer, default=DEFAULT_MONITOR_QUOTA)
    webhook_url = Column(String(500), nullable=True)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Monitor(Base):
    __tablename__ = "monitors"

    id = Column(Integer, primary_key=True, index=True)
    namespace = Column(String(63), index=True, nullable=False)
    name = Column(String(100), nullable=False)
    url = Column(String(500), nullable=False)
    interval_sec = Column(Integer, default=30)
    timeout_sec = Column(Integer, default=5)
    is_active = Column(Boolean, default=True)

    status = Column(String(16), default="PENDING")  # PENDING, UP, DOWN
    last_status_code = Column(Integer, nullable=True)
    last_latency_ms = Column(Float, nullable=True)
    ssl_days_remaining = Column(Integer, nullable=True)
    tls_version = Column(String(32), nullable=True)
    security_grade = Column(String(4), default="N/A")  # A, B, C, D, F
    missing_headers = Column(String(500), default="")
    last_checked_at = Column(DateTime, nullable=True)
    next_check_at = Column(Float, default=lambda: time.time())

    checks = relationship("CheckLog", back_populates="monitor", cascade="all, delete-orphan")


class CheckLog(Base):
    __tablename__ = "check_logs"

    id = Column(Integer, primary_key=True, index=True)
    namespace = Column(String(63), index=True, nullable=False)
    monitor_id = Column(Integer, ForeignKey("monitors.id"), index=True, nullable=False)
    status = Column(String(16), nullable=False)
    status_code = Column(Integer, nullable=True)
    latency_ms = Column(Float, nullable=True)
    security_grade = Column(String(4), default="N/A")
    error_message = Column(String(255), nullable=True)
    checked_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    monitor = relationship("Monitor", back_populates="checks")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    namespace = Column(String(63), index=True, nullable=False)
    action = Column(String(64), nullable=False)
    target = Column(String(200), nullable=False)
    actor_ip = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


Base.metadata.create_all(bind=engine)


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------
class NamespaceInitRequest(BaseModel):
    namespace: str = Field(..., min_length=2, max_length=63, pattern=r"^[a-z0-9-]+$")
    webhook_url: Optional[HttpUrl] = None


class NamespaceKeyResponse(BaseModel):
    namespace: str
    isolation_boundary: str = "kubernetes-namespace"
    max_monitors: int
    api_key: str
    issued_at: datetime


class NamespaceStatus(BaseModel):
    namespace: str
    isolation_boundary: str = "kubernetes-namespace"
    max_monitors: int
    monitor_count: int
    webhook_url: Optional[str]


class MonitorCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    url: HttpUrl
    interval_sec: int = Field(default=30, ge=10, le=3600)
    timeout_sec: int = Field(default=5, ge=1, le=30)


class MonitorResponse(BaseModel):
    id: int
    namespace: str
    name: str
    url: str
    interval_sec: int
    status: str
    last_status_code: Optional[int]
    last_latency_ms: Optional[float]
    ssl_days_remaining: Optional[int]
    tls_version: Optional[str]
    security_grade: str
    missing_headers: str
    last_checked_at: Optional[datetime]

    class Config:
        from_attributes = True


class CheckLogResponse(BaseModel):
    id: int
    namespace: str
    monitor_id: int
    status: str
    status_code: Optional[int]
    latency_ms: Optional[float]
    security_grade: str
    error_message: Optional[str]
    checked_at: datetime

    class Config:
        from_attributes = True


class AuditLogResponse(BaseModel):
    id: int
    namespace: str
    action: str
    target: str
    actor_ip: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Namespace Isolation & Security Helpers
# ---------------------------------------------------------------------------
def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_ns_key(ns: str) -> str:
    return f"pg_{ns}_{secrets.token_urlsafe(20)}"


def audit(db: Session, ns: str, action: str, target: str, request: Optional[Request] = None):
    ip = request.client.host if request and request.client else "pod-local"
    db.add(AuditLog(namespace=ns, action=action, target=target, actor_ip=ip))
    db.commit()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def enforce_namespace_boundary(
    x_namespace: Optional[str] = Header(default=None, alias="X-Namespace"),
    x_api_key: str = Header(..., alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> str:
    # Reject cross-namespace requests if caller specifies a different namespace
    if x_namespace and x_namespace.strip().lower() != TENANT_NAMESPACE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Namespace mismatch: workload is isolated to '{TENANT_NAMESPACE}', not '{x_namespace}'",
        )

    key_hash = hash_key(x_api_key.strip())

    if CONFIGURED_KEY_HASH:
        if key_hash != CONFIGURED_KEY_HASH:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid namespace API key")
        return TENANT_NAMESPACE

    cred = db.query(NamespaceCredential).filter(NamespaceCredential.namespace == TENANT_NAMESPACE).first()
    if not cred or cred.key_hash != key_hash:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid namespace API key")

    return TENANT_NAMESPACE


# ---------------------------------------------------------------------------
# SSRF Protection: only public http/https targets, every redirect hop re-checked
# ---------------------------------------------------------------------------
MAX_REDIRECTS = 3


def is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def assert_public_url(url: str) -> None:
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("Only http/https URLs are allowed")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    for info in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP):
        if is_blocked_ip(info[4][0].split("%")[0]):
            raise ValueError("Target resolves to a non-public address")


async def fetch_with_checked_redirects(client: httpx.AsyncClient, url: str):
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        await asyncio.to_thread(assert_public_url, current)
        resp = await client.get(current)
        if resp.is_redirect and "location" in resp.headers:
            current = str(httpx.URL(current).join(resp.headers["location"]))
            continue
        return resp
    raise ValueError("Too many redirects")


def inspect_tls(target_url: str) -> tuple[Optional[int], Optional[str]]:
    parsed = urlparse(target_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None, None
    port = parsed.port or 443
    try:
        assert_public_url(target_url)
    except Exception:
        return None, None
    context = ssl.create_default_context()
    try:
        with socket.create_connection((parsed.hostname, port), timeout=3.0) as sock:
            with context.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                cert = ssock.getpeercert()
                tls_ver = ssock.version()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                days = max((not_after.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days, 0)
                return days, tls_ver
    except Exception:
        return None, None


def evaluate_security_posture(
    url: str, headers_dict: Dict[str, str], tls_version: Optional[str]
) -> tuple[str, str]:
    lower_headers = {k.lower(): v for k, v in headers_dict.items()}
    missing = [h for h in SECURITY_HEADERS if h not in lower_headers]
    if not url.startswith("https://"):
        missing.append("https-transport")

    score = 100 - (len(missing) * 18)
    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        score -= 30
    score = max(score, 0)

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    return grade, ", ".join(missing)


# ---------------------------------------------------------------------------
# Background Probe & Webhook Worker (Scoped to TENANT_NAMESPACE)
# ---------------------------------------------------------------------------
probe_semaphore = asyncio.Semaphore(MAX_CONCURRENT_PROBES)


async def dispatch_webhook(webhook_url: str, payload: dict):
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(webhook_url, json=payload)
    except Exception:
        pass


async def execute_probe(monitor_id: int):
    async with probe_semaphore:
        db = SessionLocal()
        try:
            monitor = (
                db.query(Monitor)
                .filter(Monitor.id == monitor_id, Monitor.namespace == TENANT_NAMESPACE)
                .first()
            )
            if not monitor or not monitor.is_active:
                return

            prev_status = monitor.status
            start_ts = time.perf_counter()
            new_status = "DOWN"
            status_code = None
            error_msg = None
            resp_headers: Dict[str, str] = {}

            try:
                async with httpx.AsyncClient(
                    timeout=float(monitor.timeout_sec), follow_redirects=False
                ) as client:
                    resp = await fetch_with_checked_redirects(client, monitor.url)
                    status_code = resp.status_code
                    resp_headers = dict(resp.headers)
                    if 200 <= resp.status_code < 400:
                        new_status = "UP"
                    else:
                        error_msg = f"HTTP {resp.status_code}"
            except Exception as exc:
                error_msg = str(exc)[:240]

            latency_ms = round((time.perf_counter() - start_ts) * 1000, 2)
            ssl_days, tls_ver = await asyncio.to_thread(inspect_tls, monitor.url)
            sec_grade, missing_hdrs = evaluate_security_posture(monitor.url, resp_headers, tls_ver)

            now = datetime.now(timezone.utc)
            monitor.status = new_status
            monitor.last_status_code = status_code
            monitor.last_latency_ms = latency_ms
            monitor.ssl_days_remaining = ssl_days
            monitor.tls_version = tls_ver
            monitor.security_grade = sec_grade
            monitor.missing_headers = missing_hdrs
            monitor.last_checked_at = now
            monitor.next_check_at = time.time() + monitor.interval_sec

            db.add(
                CheckLog(
                    namespace=TENANT_NAMESPACE,
                    monitor_id=monitor.id,
                    status=new_status,
                    status_code=status_code,
                    latency_ms=latency_ms,
                    security_grade=sec_grade,
                    error_message=error_msg,
                    checked_at=now,
                )
            )
            db.commit()

            if prev_status != "PENDING" and prev_status != new_status:
                cred = (
                    db.query(NamespaceCredential)
                    .filter(NamespaceCredential.namespace == TENANT_NAMESPACE)
                    .first()
                )
                if cred and cred.webhook_url:
                    await dispatch_webhook(
                        cred.webhook_url,
                        {
                            "event": "monitor.status_changed",
                            "namespace": TENANT_NAMESPACE,
                            "monitor": monitor.name,
                            "url": monitor.url,
                            "previous_status": prev_status,
                            "current_status": new_status,
                            "security_grade": sec_grade,
                            "error": error_msg,
                            "timestamp": now.isoformat(),
                        },
                    )
        finally:
            db.close()


async def scheduler_loop():
    while True:
        try:
            db = SessionLocal()
            now_epoch = time.time()
            due = (
                db.query(Monitor.id)
                .filter(
                    Monitor.namespace == TENANT_NAMESPACE,
                    Monitor.is_active.is_(True),
                    Monitor.next_check_at <= now_epoch,
                )
                .all()
            )
            if due:
                ids = [m.id for m in due]
                db.query(Monitor).filter(
                    Monitor.id.in_(ids), Monitor.namespace == TENANT_NAMESPACE
                ).update({"next_check_at": now_epoch + 15}, synchronize_session=False)
                db.commit()
            db.close()

            for (m_id,) in due:
                asyncio.create_task(execute_probe(m_id))
        except Exception:
            pass
        await asyncio.sleep(2)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(scheduler_loop())
    yield
    task.cancel()


# ---------------------------------------------------------------------------
# FastAPI Routes (Namespace-Bound)
# ---------------------------------------------------------------------------
app = FastAPI(
    title=f"SecPulse ({TENANT_NAMESPACE})",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/healthz")
def healthz():
    return {
        "status": "ok",
        "namespace": TENANT_NAMESPACE,
        "isolation": "kubernetes-namespace",
    }


@app.post("/api/namespace/init", response_model=NamespaceKeyResponse, status_code=201)
def init_namespace(
    payload: NamespaceInitRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    requested_ns = payload.namespace.strip().lower()
    if requested_ns != TENANT_NAMESPACE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot initialize '{requested_ns}' inside namespace '{TENANT_NAMESPACE}'",
        )

    raw_key = generate_ns_key(TENANT_NAMESPACE)
    cred = (
        db.query(NamespaceCredential)
        .filter(NamespaceCredential.namespace == TENANT_NAMESPACE)
        .first()
    )
    if not cred:
        cred = NamespaceCredential(
            namespace=TENANT_NAMESPACE,
            key_hash=hash_key(raw_key),
            max_monitors=DEFAULT_MONITOR_QUOTA,
            webhook_url=str(payload.webhook_url) if payload.webhook_url else None,
        )
        db.add(cred)
    else:
        cred.key_hash = hash_key(raw_key)
        if payload.webhook_url is not None:
            cred.webhook_url = str(payload.webhook_url)
        cred.updated_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(cred)
    audit(db, TENANT_NAMESPACE, "NS_KEY_PROVISIONED", f"ns/{TENANT_NAMESPACE}", request)

    return NamespaceKeyResponse(
        namespace=TENANT_NAMESPACE,
        max_monitors=cred.max_monitors,
        api_key=raw_key,
        issued_at=datetime.now(timezone.utc),
    )


@app.post("/api/namespace/rotate-key", response_model=NamespaceKeyResponse)
def rotate_namespace_key(
    request: Request,
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    cred = db.query(NamespaceCredential).filter(NamespaceCredential.namespace == ns).first()
    if not cred:
        raise HTTPException(status_code=404, detail="Namespace credential record not found")

    raw_key = generate_ns_key(ns)
    cred.key_hash = hash_key(raw_key)
    cred.updated_at = datetime.now(timezone.utc)
    db.commit()
    audit(db, ns, "NS_KEY_ROTATED", f"ns/{ns}", request)

    return NamespaceKeyResponse(
        namespace=ns,
        max_monitors=cred.max_monitors,
        api_key=raw_key,
        issued_at=datetime.now(timezone.utc),
    )


@app.get("/api/namespace/status", response_model=NamespaceStatus)
def namespace_status(
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    cred = db.query(NamespaceCredential).filter(NamespaceCredential.namespace == ns).first()
    count = db.query(Monitor).filter(Monitor.namespace == ns).count()
    return NamespaceStatus(
        namespace=ns,
        max_monitors=cred.max_monitors if cred else DEFAULT_MONITOR_QUOTA,
        monitor_count=count,
        webhook_url=cred.webhook_url if cred else None,
    )


@app.get("/api/monitors", response_model=List[MonitorResponse])
def list_monitors(
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    return (
        db.query(Monitor)
        .filter(Monitor.namespace == ns)
        .order_by(Monitor.id.asc())
        .all()
    )


@app.post("/api/monitors", response_model=MonitorResponse, status_code=201)
async def create_monitor(
    payload: MonitorCreate,
    request: Request,
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    cred = db.query(NamespaceCredential).filter(NamespaceCredential.namespace == ns).first()
    quota = cred.max_monitors if cred else DEFAULT_MONITOR_QUOTA
    count = db.query(Monitor).filter(Monitor.namespace == ns).count()
    if count >= quota:
        raise HTTPException(status_code=403, detail=f"Namespace quota reached ({quota})")

    monitor = Monitor(
        namespace=ns,
        name=payload.name,
        url=str(payload.url),
        interval_sec=payload.interval_sec,
        timeout_sec=payload.timeout_sec,
        next_check_at=time.time(),
    )
    db.add(monitor)
    db.commit()
    db.refresh(monitor)
    audit(db, ns, "MONITOR_CREATED", f"ns/{ns}/monitor/{monitor.name}", request)
    asyncio.create_task(execute_probe(monitor.id))
    return monitor


@app.delete("/api/monitors/{monitor_id}", status_code=204)
def delete_monitor(
    monitor_id: int,
    request: Request,
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    monitor = (
        db.query(Monitor)
        .filter(Monitor.id == monitor_id, Monitor.namespace == ns)
        .first()
    )
    if not monitor:
        raise HTTPException(status_code=404, detail="Monitor not found in namespace")
    target = f"ns/{ns}/monitor/{monitor.name}"
    db.delete(monitor)
    db.commit()
    audit(db, ns, "MONITOR_DELETED", target, request)


@app.get("/api/logs", response_model=List[CheckLogResponse])
def get_logs(
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    return (
        db.query(CheckLog)
        .filter(CheckLog.namespace == ns)
        .order_by(desc(CheckLog.id))
        .limit(25)
        .all()
    )


@app.get("/api/audit-logs", response_model=List[AuditLogResponse])
def get_audit_logs(
    ns: str = Depends(enforce_namespace_boundary),
    db: Session = Depends(get_db),
):
    return (
        db.query(AuditLog)
        .filter(AuditLog.namespace == ns)
        .order_by(desc(AuditLog.id))
        .limit(25)
        .all()
    )


# ---------------------------------------------------------------------------
# Namespace-Isolated Dashboard UI (unfinished placeholder, not served yet)
# ---------------------------------------------------------------------------
DASHBOARD_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SecPulse — Namespace: {TENANT_NAMESPACE}</title>
  <style>
    :root {{ --bg: #0b1120; --card: #111827; --border: #1f2937; --text: #f3f4f6; --muted: #9ca3af; --accent: #22d3ee; --ok: #22c55e; --bad: #ef4444; --warn: #f59e0b; }}
    * {{ box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }}
    body {{ margin: 0; background: var(--bg); color: var(--text); padding: 24px; }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 20px; }}
    .ns-pill {{ background: #083344; color: var(--accent); border: 1px solid var(--accent); padding: 4px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }}
  </style>
</head>
<body></body>
</html>
"""
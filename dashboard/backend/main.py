"""
dashboard/backend/main.py
============================
FastAPI application for the SOC Dashboard.

Serves:
  - WebSocket /ws/live  → Real-time pipeline event stream
  - REST /api/graph     → DBRG graph snapshot (Cytoscape.js format)
  - REST /api/stats     → Pipeline statistics from all stages
  - REST /api/events    → Recent events with optional tier filter
  - REST /api/health    → Backend health check
  - Static files        → Built React frontend (production)

Usage:
  uvicorn dashboard.backend.main:app --host 0.0.0.0 --port 8000 --reload
"""

import asyncio
from contextlib import asynccontextmanager
import logging
import os
import platform
import sys
import warnings
from pathlib import Path
from typing import Optional

# Suppress scikit-learn version mismatch warnings on unpickling
warnings.filterwarnings("ignore", message="Trying to unpickle estimator")

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

# Ensure project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.backend.websocket_manager import WebSocketManager
from dashboard.backend.pipeline_bridge import PipelineBridge
from collector.fanotify_monitor import resolve_sensor_mode
from collector.file_monitor import discover_system_watch_paths

# Suppress verbose debug logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


class AttackRequest(BaseModel):
    profile: str = "lockbit"
    num_files: int = 13
    auto_resolve: Optional[str] = None


class ResolveRequest(BaseModel):
    pid: int
    verdict: str  # "MALICIOUS" or "FALSE_POSITIVE"


class BenignRequest(BaseModel):
    num_files: int = 5

# ── Shared instances & Lifecycle ──────────────────────────────────────────

ws_manager = WebSocketManager()


def _load_monitor_settings() -> dict:
    """Resolve Stage 1 sensor mode and Windows/Linux mounts dynamically."""
    sensor = os.environ.get("ARDS_SENSOR", "").strip().lower()
    mount = os.environ.get("ARDS_MOUNT", "").strip()
    winfsp_mount = os.environ.get("ARDS_WINFSP_MOUNT", "").strip()
    winfsp_backing = os.environ.get("ARDS_WINFSP_BACKING", "").strip()
    etw_session = os.environ.get("ARDS_ETW_SESSION", "").strip()
    sync_perm_env = os.environ.get("ARDS_FANOTIFY_SYNC_PERM", "").strip().lower()
    sync_perm = True if not sync_perm_env else sync_perm_env in ("1", "true", "yes")
    enable_companion_etw = True
    fallback_buffer_bytes = 2 * 1024 * 1024

    cfg_path = PROJECT_ROOT / "config.yaml"
    if cfg_path.is_file():
        try:
            import yaml  # type: ignore[import-untyped]
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg = yaml.safe_load(f) or {}
            mon = cfg.get("monitor", {}) or {}
            if not sensor:
                sensor = str(mon.get("sensor", "auto")).strip().lower()
            if not mount:
                mount = str(mon.get("fanotify_mount", "/mnt/user_home")).strip()
            if not winfsp_mount:
                winfsp_mount = str(mon.get("winfsp_mount", "")).strip()
            if not winfsp_backing:
                winfsp_backing = str(mon.get("winfsp_backing_dir", "")).strip()
            if not etw_session:
                etw_session = str(mon.get("etw_session_name", "ARDS_ETW_FileMonitor")).strip()
            if not sync_perm_env and "fanotify_sync_perm" in mon:
                sync_perm = bool(mon.get("fanotify_sync_perm", True))
            if "enable_companion_etw" in mon:
                enable_companion_etw = bool(mon.get("enable_companion_etw", True))
            if "fallback_buffer_bytes" in mon:
                fallback_buffer_bytes = int(mon.get("fallback_buffer_bytes", fallback_buffer_bytes))
        except Exception as exc:
            logger.warning("[Backend] Failed to load monitor settings from config.yaml: %s", exc)

    if not mount:
        mount = "/mnt/user_home"
    if not etw_session:
        etw_session = "ARDS_ETW_FileMonitor"
    strict = os.environ.get("ARDS_STRICT_SENSOR", "").strip().lower() in ("1", "true", "yes")
    resolved_sensor = resolve_sensor_mode(
        sensor or "auto",
        mount_path=mount,
        winfsp_mount=winfsp_mount or None,
        winfsp_backing_dir=winfsp_backing or None,
        allow_fallback=not strict,
    )
    active_mount = winfsp_mount if resolved_sensor == "winfsp" and winfsp_mount else mount
    return {
        "sensor": resolved_sensor,
        "mount": active_mount,
        "sync_perm": sync_perm,
        "winfsp_backing": winfsp_backing or None,
        "etw_session": etw_session,
        "enable_companion_etw": enable_companion_etw,
        "fallback_buffer_bytes": fallback_buffer_bytes,
    }


def _resolve_sandbox_dir(sensor_mode: str, active_mount: str) -> Path:
    """
    Resolve the attack/demo target directory dynamically for Windows and Linux.
    Uses ``~/Downloads`` directly (or active pre-write mount in fanotify/winfsp mode).
    """
    custom_sandbox = os.environ.get("ARDS_SANDBOX_DIR", "").strip()
    if custom_sandbox:
        try:
            target = Path(custom_sandbox).expanduser().resolve()
            target.mkdir(parents=True, exist_ok=True)
            return target
        except (PermissionError, OSError) as exc:
            logger.warning("[Backend] Custom ARDS_SANDBOX_DIR unusable (%s): %s", custom_sandbox, exc)

    if sensor_mode in ("fanotify", "winfsp") and active_mount and Path(active_mount).is_dir():
        return Path(active_mount).resolve()

    try:
        downloads_dir = (Path.home() / "Downloads").resolve()
        downloads_dir.mkdir(parents=True, exist_ok=True)
        return downloads_dir
    except (PermissionError, OSError):
        fallback = (PROJECT_ROOT / "monitored_test_dir").resolve()
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


_MON_CFG = _load_monitor_settings()
SENSOR_MODE = _MON_CFG["sensor"]
FANOTIFY_MOUNT = _MON_CFG["mount"]
FANOTIFY_SYNC_PERM = _MON_CFG["sync_perm"]
SANDBOX_DIR = _resolve_sandbox_dir(SENSOR_MODE, FANOTIFY_MOUNT)

if SENSOR_MODE == "fanotify":
    _watch_paths = [str(SANDBOX_DIR)]
    _shallow_paths = []
    _system_wide = False
else:
    _custom_watch = os.environ.get("ARDS_WATCH_PATHS", "").strip()
    if _custom_watch:
        _watch_paths = [str(Path(p).expanduser().resolve()) for p in _custom_watch.split(os.pathsep) if p.strip()]
        _shallow_paths = []
        _system_wide = False
    else:
        _watch_paths, _shallow_paths = discover_system_watch_paths()
        _system_wide = True
    _monitored_fallback = str((PROJECT_ROOT / "monitored_test_dir").resolve())
    if _monitored_fallback not in _watch_paths and not any(
        _monitored_fallback.startswith(p.rstrip("\\/") + os.sep) for p in _watch_paths
    ):
        _watch_paths.append(_monitored_fallback)

WATCH_DIR = SANDBOX_DIR

bridge = PipelineBridge(
    watch_paths=_watch_paths,
    ws_manager=ws_manager,
    sandbox_dir=SANDBOX_DIR,
    sensor=SENSOR_MODE,
    fanotify_mount=FANOTIFY_MOUNT,
    fanotify_sync_perm=FANOTIFY_SYNC_PERM,
    shallow_watch_paths=_shallow_paths,
    exempt_os_paths=_system_wide,
    system_wide=_system_wide,
    winfsp_backing_dir=_MON_CFG["winfsp_backing"],
    etw_session_name=_MON_CFG["etw_session"],
    enable_companion_etw=_MON_CFG["enable_companion_etw"],
    fallback_buffer_bytes=_MON_CFG["fallback_buffer_bytes"],
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for startup and shutdown."""
    loop = asyncio.get_running_loop()
    bridge.start(loop)
    logger.info(
        "SOC Dashboard backend started. System-wide=%s (%d watch roots, target=%s)",
        bridge.system_wide,
        len(bridge.watch_paths) + len(bridge.shallow_watch_paths),
        WATCH_DIR,
    )
    yield
    bridge.stop()
    logger.info("SOC Dashboard backend stopped.")


# ── FastAPI Application ──────────────────────────────────────────────────

app = FastAPI(
    title="AI Ransomware Defense — SOC Dashboard",
    description="Real-time SOC Dashboard for the 12-Stage Ransomware Defense Pipeline",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS: allow React dev server at localhost:5173
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── WebSocket: Real-time pipeline events ─────────────────────────────────

@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    """
    WebSocket endpoint for real-time pipeline event streaming.
    Each connected browser client receives pipeline_event JSON messages
    as events flow through Stages 1–6.
    """
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep-alive: wait for client messages (ping/pong or close)
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


# ── REST: DBRG Graph Snapshot ────────────────────────────────────────────

@app.get("/api/graph")
async def get_graph():
    """
    Returns the current DBRG graph in Cytoscape.js-compatible format.
    Used by the DBRGGraph component to render the interactive graph.

    Returns: {nodes: [{data: {id, label, type, ...}}], edges: [{data: {source, target, weight, ...}}]}
    """
    return bridge.get_graph_json()


# ── REST: Pipeline Statistics ────────────────────────────────────────────

@app.get("/api/stats")
async def get_stats():
    """
    Returns aggregate statistics from all pipeline stages.
    Used by the StatsPanel and Sidebar components.

    Returns: {stage_1: {...}, stage_3: {...}, stage_5: {...}, stage_6: {...}, ws_clients: int}
    """
    return bridge.get_pipeline_stats()


# ── REST: Recent Events ─────────────────────────────────────────────────

@app.get("/api/events")
async def get_events(
    limit: int = Query(default=50, ge=1, le=500),
    tier: Optional[str] = Query(default=None),
):
    """
    Returns recent pipeline events, optionally filtered by threat tier.

    Query params:
      limit: Max events to return (1–500, default 50)
      tier: Filter by threat tier (BENIGN, ELEVATED, HIGH, CRITICAL)
    """
    return bridge.get_recent_events(limit=limit, tier_filter=tier)


# ── REST: Health Check ───────────────────────────────────────────────────

@app.get("/api/health")
async def health_check():
    """Backend health check endpoint."""
    return {
        "status": "ok",
        "stages_active": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        "ws_clients": ws_manager.client_count,
        "pipeline_running": bridge._running,
        "os_platform": platform.system(),
        "hostname": platform.node(),
        "sandbox_dir": str(bridge.sandbox_dir),
        "watch_paths": bridge.watch_paths,
        "sensor_mode": bridge.sensor_mode,
        "sensor_capabilities": bridge.sensor_capabilities.to_dict(),
        "observer_backend": bridge.get_pipeline_stats()["stage_1"]["observer_backend"],
        "fanotify_mount": bridge.fanotify_mount if bridge.sensor_mode in ("fanotify", "winfsp") else None,
        "vault_dir": bridge._vault_dir,
        "enforce_dry_run": bridge.enforcer.dry_run,
    }


# ── REST: Launch Simulated Attack (Stage 8) ──────────────────────────────

@app.post("/api/attack")
async def launch_attack(req: AttackRequest):
    """Launch a Stage 8 simulated ransomware attack with live Stages 2-10 integration."""
    valid_profiles = ["lockbit", "wannacry", "blackcat", "intermittent", "partial", "multihop", "proctree"]
    if req.profile.lower() not in valid_profiles:
        return {"error": f"Invalid profile. Choose from: {valid_profiles}"}
    if req.num_files < 1 or req.num_files > 50:
        return {"error": "num_files must be between 1 and 50"}
    if req.auto_resolve and req.auto_resolve.upper() not in ("MALICIOUS", "FALSE_POSITIVE"):
        return {"error": "auto_resolve must be MALICIOUS or FALSE_POSITIVE"}
    return bridge.launch_attack(
        req.profile.lower(),
        req.num_files,
        auto_resolve=req.auto_resolve.upper() if req.auto_resolve else None,
    )


# ── REST: Benign Activity Simulator (Stage 1 Live OS Telemetry) ──────────

@app.post("/api/benign")
async def simulate_benign(req: BenignRequest):
    """Trigger benign file activity in WATCH_DIR for live Stage 1-7 telemetry."""
    if req.num_files < 1 or req.num_files > 20:
        return {"error": "num_files must be between 1 and 20"}
    return bridge.simulate_benign(req.num_files)


# ── REST: Resolve Contained Threat (Stage 10) ────────────────────────────

@app.post("/api/resolve")
async def resolve_threat(req: ResolveRequest):
    """Resolve a contained threat via Stage 10 Enforcer (MALICIOUS or FALSE_POSITIVE)."""
    valid_verdicts = ["MALICIOUS", "FALSE_POSITIVE"]
    if req.verdict.upper() not in valid_verdicts:
        return {"error": f"Invalid verdict. Choose from: {valid_verdicts}"}
    try:
        return bridge.resolve_threat(req.pid, req.verdict.upper())
    except Exception as e:
        logger.warning("[API] Resolve failed for PID=%s: %s", req.pid, e)
        return {"error": str(e)}


# ── REST: Containment & Enforcer Status (Stages 9-10) ────────────────────

@app.get("/api/containment")
async def get_containment():
    """Returns current containment state, pending resolutions, and resolution history."""
    return bridge.get_containment_status()


@app.get("/api/enforcer")
async def get_enforcer():
    """Returns Stage 10 Enforcer statistics (vault, ACLs, resolutions)."""
    return bridge.enforcer.get_stats()


# ── REST: Attack Session Status (Stage 8) ────────────────────────────────

@app.get("/api/attack/{attack_id}")
async def get_attack_status(attack_id: str):
    """Get the status of a launched attack."""
    return bridge.get_attack_status(attack_id)


# ── Serve React Frontend (production build) ──────────────────────────────

FRONTEND_BUILD = PROJECT_ROOT / "dashboard" / "frontend" / "dist"
if FRONTEND_BUILD.exists():
    app.mount(
        "/assets",
        StaticFiles(directory=str(FRONTEND_BUILD / "assets")),
        name="static-assets",
    )

    @app.get("/")
    async def serve_frontend():
        return FileResponse(str(FRONTEND_BUILD / "index.html"))

    @app.get("/{full_path:path}")
    async def serve_frontend_fallback(full_path: str):
        """SPA fallback: serve index.html for client-side routing."""
        file_path = FRONTEND_BUILD / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(str(file_path))
        return FileResponse(str(FRONTEND_BUILD / "index.html"))


# ── Direct Execution Entry Point ─────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    # Pass app instance directly so 'python main.py' works reliably from any working directory
    uvicorn.run(app, host="0.0.0.0", port=8000)



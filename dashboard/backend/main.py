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


def _load_monitor_settings() -> tuple:
    """Resolve Stage 1 sensor mode and fanotify mount from env vars or config.yaml."""
    sensor = os.environ.get("ARDS_SENSOR", "").strip().lower()
    mount = os.environ.get("ARDS_MOUNT", "").strip()
    sync_perm_env = os.environ.get("ARDS_FANOTIFY_SYNC_PERM", "").strip().lower()
    sync_perm = True if not sync_perm_env else sync_perm_env in ("1", "true", "yes")

    cfg_path = PROJECT_ROOT / "config.yaml"
    if cfg_path.is_file():
        try:
            import yaml  # type: ignore[import-untyped]
            with open(cfg_path, "r") as f:
                cfg = yaml.safe_load(f) or {}
            mon = cfg.get("monitor", {}) or {}
            if not sensor:
                sensor = str(mon.get("sensor", "inotify")).strip().lower()
            if not mount:
                mount = str(mon.get("fanotify_mount", "/mnt/user_home")).strip()
            if not sync_perm_env and "fanotify_sync_perm" in mon:
                sync_perm = bool(mon.get("fanotify_sync_perm", True))
        except Exception as exc:
            logger.warning("[Backend] Failed to load monitor settings from config.yaml: %s", exc)

    if sensor not in ("inotify", "fanotify"):
        sensor = "inotify"
    if not mount:
        mount = "/mnt/user_home"
    return sensor, mount, sync_perm


SENSOR_MODE, FANOTIFY_MOUNT, FANOTIFY_SYNC_PERM = _load_monitor_settings()

# Monitor the dedicated user-data mount in fanotify mode, or the complete VM Downloads
# directory in inotify mode (isolated inside this VM/OS).
if SENSOR_MODE == "fanotify" and Path(FANOTIFY_MOUNT).is_dir():
    SANDBOX_DIR = Path(FANOTIFY_MOUNT).resolve()
    WATCH_DIR = SANDBOX_DIR
else:
    try:
        DOWNLOADS_DIR = (Path.home() / "Downloads").resolve()
        DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
        SANDBOX_DIR = DOWNLOADS_DIR
        WATCH_DIR = DOWNLOADS_DIR
    except (PermissionError, OSError):
        SANDBOX_DIR = (PROJECT_ROOT / "monitored_test_dir").resolve()
        SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
        WATCH_DIR = SANDBOX_DIR

_watch_paths = [str(WATCH_DIR)]
_monitored_fallback = str((PROJECT_ROOT / "monitored_test_dir").resolve())
if SENSOR_MODE != "fanotify" and _monitored_fallback not in _watch_paths:
    _watch_paths.append(_monitored_fallback)

bridge = PipelineBridge(
    watch_paths=_watch_paths,
    ws_manager=ws_manager,
    sandbox_dir=SANDBOX_DIR,
    sensor=SENSOR_MODE,
    fanotify_mount=FANOTIFY_MOUNT,
    fanotify_sync_perm=FANOTIFY_SYNC_PERM,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for startup and shutdown."""
    loop = asyncio.get_running_loop()
    bridge.start(loop)
    logger.info("SOC Dashboard backend started. Watching: %s", WATCH_DIR)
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
        "watch_paths": bridge.watch_paths,
        "sensor_mode": bridge.sensor_mode,
        "fanotify_mount": bridge.fanotify_mount if bridge.sensor_mode == "fanotify" else None,
        "vault_dir": bridge._vault_dir,
        "enforce_dry_run": bridge.enforcer.dry_run,
    }


# ── REST: Launch Simulated Attack (Stage 8) ──────────────────────────────

@app.post("/api/attack")
async def launch_attack(req: AttackRequest):
    """Launch a Stage 8 simulated ransomware attack with live Stages 2-10 integration."""
    valid_profiles = ["lockbit", "wannacry", "blackcat"]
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



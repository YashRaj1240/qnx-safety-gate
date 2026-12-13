"""FastAPI web server for the QNX-SafetyGate SDV Cockpit & Firewall UI."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
import threading

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel

from dashboard.policy_engine import SafetyGateEngine

APP_DIR = Path(__file__).resolve().parent
engine = SafetyGateEngine()


def _warm_qnx_bridge() -> None:
    if engine.qnx_ssh_target:
        with engine._ssh_lock:
            try:
                engine._ensure_ssh_shell()
            except Exception:
                pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if engine.qnx_ssh_target:
        threading.Thread(target=_warm_qnx_bridge, daemon=True).start()
    yield
    engine._close_ssh_shell()


app = FastAPI(title="QNX-SafetyGate SDV Cockpit", lifespan=lifespan)


class VehicleUpdate(BaseModel):
    speed_kph: int | None = None
    gear: str | None = None
    brake: int | None = None
    battery_mv: int | None = None
    reset_body_closures: bool = False


class PromptRequest(BaseModel):
    prompt: str


class FloodRequest(BaseModel):
    count: int = 14


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(APP_DIR / "index.html")


@app.get("/api/state")
def get_state() -> dict:
    return engine.snapshot()


@app.post("/api/vehicle")
def update_vehicle(body: VehicleUpdate) -> dict:
    return engine.update_vehicle_state(
        speed_kph=body.speed_kph,
        gear=body.gear,
        brake=body.brake,
        battery_mv=body.battery_mv,
        reset_body_closures=body.reset_body_closures,
    )


@app.post("/api/prompt")
def send_prompt(body: PromptRequest) -> dict:
    return engine.evaluate_intent(body.prompt)


@app.post("/api/flood")
def run_flood(body: FloodRequest) -> dict:
    return engine.evaluate_flood(body.count)


@app.post("/api/fault")
def inject_fault() -> dict:
    return engine.simulate_fault_recovery()


@app.post("/api/reset")
def reset_state() -> dict:
    return engine.reset()

"""sentinelX dashboard API.

The sentinel engine pushes alerts and a 1-second heartbeat (stats + current
blocks). The heartbeat response carries any pending commands (unblock/reset)
back to the engine. The web UI polls /api/state.
"""
import ipaddress
import time
from collections import deque
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

STATIC = Path(__file__).parent / "static"

app = FastAPI(title="sentinelX")

state = {
    "alerts": deque(maxlen=200),
    "history": deque(maxlen=120),  # last 2 minutes of {ts, pps, syn_pps}
    "stats": {"pps": 0, "syn_pps": 0, "top_talkers": [], "blocked": []},
    "last_heartbeat": 0.0,
    "commands": [],
}


class IPBody(BaseModel):
    ip: str


@app.post("/api/alerts")
def add_alert(alert: dict):
    state["alerts"].appendleft(alert)
    return {"ok": True}


@app.post("/api/heartbeat")
def heartbeat(stats: dict):
    now = time.time()
    state["stats"] = stats
    state["last_heartbeat"] = now
    state["history"].append(
        {"ts": now, "pps": stats.get("pps", 0), "syn_pps": stats.get("syn_pps", 0)}
    )
    cmds, state["commands"] = state["commands"], []
    return {"commands": cmds}


@app.get("/api/state")
def get_state():
    return {
        "online": time.time() - state["last_heartbeat"] < 3,
        "stats": state["stats"],
        "history": list(state["history"]),
        "alerts": list(state["alerts"])[:50],
        "alert_count": len(state["alerts"]),
    }


@app.post("/api/unblock")
def unblock(body: IPBody):
    try:
        ip = str(ipaddress.IPv4Address(body.ip))
    except ValueError:
        raise HTTPException(400, "invalid IP")
    state["commands"].append({"action": "unblock", "ip": ip})
    return {"ok": True}


@app.post("/api/reset")
def reset():
    state["commands"].append({"action": "reset"})
    state["alerts"].clear()
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")

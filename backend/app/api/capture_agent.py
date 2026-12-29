import os
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models import User
from app.network_models import NetworkCaptureSession, NetworkPacket

router = APIRouter(prefix="/capture-agent", tags=["Windows Capture Agent"])

ALLOWED_ROLES = ("Administrator", "Security Analyst")

# MVP: one connected Windows agent per Render backend process.
AGENT = {"connected": False, "last_seen": None, "interfaces": [], "active_capture_id": None}
COMMANDS: list[dict[str, Any]] = []


def require_agent(x_agent_token: str = Header(default="")):
    expected = os.getenv("CAPTURE_AGENT_TOKEN", "")
    if not expected or not secrets.compare_digest(x_agent_token, expected):
        raise HTTPException(status_code=401, detail="Invalid capture agent token.")


class InterfaceItem(BaseModel):
    index: int
    name: str
    device: str


class HeartbeatBody(BaseModel):
    interfaces: list[InterfaceItem] = []
    active_capture_id: int | None = None


class StartBody(BaseModel):
    interface_index: int = Field(ge=1)


class PacketItem(BaseModel):
    captured_at: datetime
    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: str = "UNKNOWN"
    source_port: int | None = None
    destination_port: int | None = None
    packet_length: int = Field(ge=0)
    protocol_stack: str | None = None
    interface_name: str


class PacketBatch(BaseModel):
    capture_id: int
    packets: list[PacketItem] = Field(max_length=500)


@router.get("/status")
def agent_status(
    current_user: User = Depends(require_roles(*ALLOWED_ROLES)),
):
    last_seen = AGENT["last_seen"]
    connected = bool(
        AGENT["connected"]
        and last_seen
        and (datetime.now(timezone.utc) - last_seen).total_seconds() < 20
    )
    return {
    "connected": connected,
    "running": bool(connected and AGENT["active_capture_id"]),
    "last_seen": last_seen,
    "interfaces": AGENT["interfaces"] if connected else [],
    "capture_id": AGENT["active_capture_id"],
}


@router.get("/interfaces")
def agent_interfaces(
    current_user: User = Depends(require_roles(*ALLOWED_ROLES)),
):
    last_seen = AGENT["last_seen"]
    connected = bool(
        AGENT["connected"]
        and last_seen
        and (datetime.now(timezone.utc) - last_seen).total_seconds() < 20
    )
    if not connected:
        raise HTTPException(
            status_code=503,
            detail="Windows capture agent is offline. Start capture_agent.py on your laptop.",
        )
    return {"interfaces": AGENT["interfaces"]}


@router.post("/captures/start")
def request_capture_start(
    body: StartBody,
    current_user: User = Depends(require_roles(*ALLOWED_ROLES)),
    db: Session = Depends(get_db),
):
    last_seen = AGENT["last_seen"]
    connected = bool(
        AGENT["connected"]
        and last_seen
        and (datetime.now(timezone.utc) - last_seen).total_seconds() < 20
    )
    if not connected:
        raise HTTPException(status_code=503, detail="Windows capture agent is offline.")

    interface = next(
        (item for item in AGENT["interfaces"] if item["index"] == body.interface_index),
        None,
    )
    if not interface:
        raise HTTPException(status_code=404, detail="Network interface not found.")

    if AGENT["active_capture_id"]:
        raise HTTPException(status_code=409, detail="A capture is already active.")

    capture = NetworkCaptureSession(
        interface_id=interface["device"],
        interface_name=interface["name"],
        status="starting",
        started_by_id=current_user.id,
    )
    db.add(capture)
    db.commit()
    db.refresh(capture)

    COMMANDS.append({
        "action": "start",
        "capture_id": capture.id,
        "interface": interface,
    })
    AGENT["active_capture_id"] = capture.id

    return {
        "capture_id": capture.id,
        "interface_name": interface["name"],
        "status": "starting",
    }


@router.post("/captures/{capture_id}/stop")
def request_capture_stop(
    capture_id: int,
    current_user: User = Depends(require_roles(*ALLOWED_ROLES)),
    db: Session = Depends(get_db),
):
    capture = db.get(NetworkCaptureSession, capture_id)
    if not capture:
        raise HTTPException(status_code=404, detail="Capture session not found.")
    if capture.status not in ("starting", "running"):
        raise HTTPException(status_code=409, detail="Capture is not active.")

    COMMANDS.append({"action": "stop", "capture_id": capture_id})
    return {"message": "Capture stop requested.", "capture_id": capture_id}


@router.post("/agent/heartbeat", dependencies=[Depends(require_agent)])
def agent_heartbeat(body: HeartbeatBody):
    AGENT["connected"] = True
    AGENT["last_seen"] = datetime.now(timezone.utc)
    AGENT["interfaces"] = [item.model_dump() for item in body.interfaces]
    AGENT["active_capture_id"] = body.active_capture_id
    return {"ok": True}


@router.get("/agent/commands", dependencies=[Depends(require_agent)])
def agent_commands():
    pending = COMMANDS.copy()
    COMMANDS.clear()
    return {"commands": pending}


@router.post("/agent/packets", dependencies=[Depends(require_agent)])
def agent_upload_packets(body: PacketBatch, db: Session = Depends(get_db)):
    capture = db.get(NetworkCaptureSession, body.capture_id)
    if not capture:
        raise HTTPException(status_code=404, detail="Capture session not found.")
    if capture.status == "failed":
        raise HTTPException(status_code=409, detail="Capture session is no longer active.")

    rows = [
        NetworkPacket(
            capture_id=body.capture_id,
            captured_at=packet.captured_at,
            source_ip=packet.source_ip,
            destination_ip=packet.destination_ip,
            protocol=packet.protocol,
            source_port=packet.source_port,
            destination_port=packet.destination_port,
            packet_length=packet.packet_length,
            protocol_stack=packet.protocol_stack,
            interface_name=packet.interface_name,
        )
        for packet in body.packets
    ]
    if rows:
        db.add_all(rows)
        capture.packet_count = (capture.packet_count or 0) + len(rows)
        capture.total_bytes = (capture.total_bytes or 0) + sum(
            packet.packet_length for packet in body.packets
        )
        if capture.status == "starting":
            capture.status = "running"
        db.commit()

    return {"accepted": len(rows)}


@router.post("/agent/capture-stopped", dependencies=[Depends(require_agent)])
def agent_capture_stopped(capture_id: int, db: Session = Depends(get_db)):
    capture = db.get(NetworkCaptureSession, capture_id)
    if capture:
        capture.status = "stopped"
        capture.stopped_at = datetime.now(timezone.utc)
        db.commit()
    if AGENT["active_capture_id"] == capture_id:
        AGENT["active_capture_id"] = None
    return {"ok": True}
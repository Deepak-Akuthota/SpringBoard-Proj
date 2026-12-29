from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models import AuditLog, User
from app.services.intrusion_prediction import (
    WINDOW_OPTIONS,
    build_prediction_analysis,
    get_dataset_status,
    get_model_status,
    train_model,
)

router = APIRouter(prefix="/intrusion-prediction", tags=["Intrusion Prediction"])
VIEW_ROLES = ("Administrator", "Security Analyst", "Team Lead / Supervisor")


def demo_analysis(window_minutes):
    now = datetime.now(timezone.utc)

    predictions = [
        {
            "source_ip": "192.168.1.105",
            "destination_ip": "45.33.32.156",
            "destination_port": 443,
            "source_port": 51234,
            "protocol_code": 6,
            "packet_count": 1842,
            "attack_probability": 97.2,
            "risk_score": 97,
            "risk_band": "CRITICAL_REVIEW",
            "likelihood": "Critical",
        },
        {
            "source_ip": "192.168.1.110",
            "destination_ip": "103.21.244.0",
            "destination_port": 80,
            "source_port": 49821,
            "protocol_code": 6,
            "packet_count": 932,
            "attack_probability": 86.4,
            "risk_score": 86,
            "risk_band": "HIGH",
            "likelihood": "High",
        },
        {
            "source_ip": "192.168.1.115",
            "destination_ip": "8.8.8.8",
            "destination_port": 53,
            "source_port": 53001,
            "protocol_code": 17,
            "packet_count": 620,
            "attack_probability": 64.5,
            "risk_score": 65,
            "risk_band": "MEDIUM",
            "likelihood": "Medium",
        },
        {
            "source_ip": "192.168.1.120",
            "destination_ip": "172.217.160.0",
            "destination_port": 443,
            "source_port": 50122,
            "protocol_code": 6,
            "packet_count": 410,
            "attack_probability": 22.1,
            "risk_score": 22,
            "risk_band": "LOW",
            "likelihood": "Low",
        },
        {
            "source_ip": "192.168.1.125",
            "destination_ip": "185.199.108.153",
            "destination_port": 443,
            "source_port": 51100,
            "protocol_code": 6,
            "packet_count": 275,
            "attack_probability": 78.3,
            "risk_score": 78,
            "risk_band": "HIGH",
            "likelihood": "High",
        },
    ]

    points = [
        {
            "day": (now - timedelta(days=i)).strftime("%Y-%m-%d"),
            "packet_count": count,
        }
        for i, count in enumerate([1250, 1480, 1100, 1750, 1620, 1920, 2100][::-1])
    ]

    return {
        "demo_mode": True,
        "generated_at": now.isoformat(),
        "window_minutes": window_minutes,
        "flows_analyzed": 5,
        "packets_analyzed": sum(p["packet_count"] for p in predictions),
        "scored_flows": 5,
        "packet_limit_reached": False,
        "predictions": predictions,
        "risk_distribution": {
            "LOW": 1,
            "MEDIUM": 1,
            "HIGH": 2,
            "CRITICAL_REVIEW": 1,
        },
        "probability_distribution": [
            {"range": "0–20%", "count": 0},
            {"range": "20–40%", "count": 1},
            {"range": "40–60%", "count": 0},
            {"range": "60–80%", "count": 2},
            {"range": "80–100%", "count": 2},
        ],
        "daily_history": {
            "lookback_days": 30,
            "points": points,
            "next_active_day_packet_estimate": 1850,
            "estimate_method": "Illustrative demo baseline",
        },
        "recurrent_patterns": [
            {
                "source_ip": "192.168.1.105",
                "destination_ip": "45.33.32.156",
                "source_port": 51234,
                "destination_port": 443,
                "protocol": "TCP",
                "active_days": 5,
                "capture_sessions": 3,
                "repeat_probability": 83.3,
            },
            {
                "source_ip": "192.168.1.110",
                "destination_ip": "103.21.244.0",
                "source_port": 49821,
                "destination_port": 80,
                "protocol": "TCP",
                "active_days": 3,
                "capture_sessions": 2,
                "repeat_probability": 50.0,
            },
        ],
        "model_status": {
            "status": "DEMO_DATA",
            "trained_at": None,
            "metrics": None,
            "message": "Illustrative sample predictions. No trained model is currently loaded.",
            "algorithm": "Illustrative sample output",
        },
        "dataset_status": {
            "available": False,
            "dataset_name": "Demo mode",
            "size_bytes": 0,
            "required_columns": [],
            "missing_columns": [],
            "ready_for_training": False,
            "message": "Demo data is being displayed because the training dataset is unavailable.",
        },
    }


@router.get("/dataset/status")
def dataset_status(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return get_dataset_status()


@router.get("/model/status")
def model_status(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return get_model_status()


@router.post("/model/train")
def train_intrusion_model(
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Administrator")),
):
    try:
        metadata = train_model()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    db.add(AuditLog(
        actor_user_id=actor.id,
        action="INTRUSION_PREDICTION_MODEL_TRAINED",
        target_type="IntrusionPredictionModel",
        target_id="module4-binary-attack-model",
        status="SUCCESS",
        details={
            "dataset_name": metadata.get("dataset_name"),
            "sample_rows_used": metadata.get("sample_rows_used"),
            "metrics": metadata.get("metrics"),
            "algorithm": metadata.get("algorithm"),
        },
    ))
    db.commit()
    return metadata


@router.get("/analysis")
def prediction_analysis(
    window_minutes: int = Query(default=60),
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles(*VIEW_ROLES)),
):
    if window_minutes not in WINDOW_OPTIONS:
        raise HTTPException(
            status_code=422,
            detail=f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.",
        )

    try:
        result = build_prediction_analysis(db, window_minutes)

        if result.get("model_status", {}).get("status") != "TRAINED":
            return demo_analysis(window_minutes)

        return result

    except RuntimeError:
        return demo_analysis(window_minutes)
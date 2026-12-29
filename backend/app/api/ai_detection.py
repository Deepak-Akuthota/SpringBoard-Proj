import math
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.db.session import get_db
from app.models import AuditLog, User
from app.services.ai_detection import (
    WINDOW_OPTIONS,
    build_ai_detection_analysis,
    classify_single_flow,
    get_h5_artifact_info,
    get_model_status,
    train_and_compare_models,
)

router = APIRouter(prefix="/ai-detection", tags=["AI Detection"])
VIEW_ROLES = ("Administrator", "Security Analyst", "Team Lead / Supervisor")


def _sanitise(obj):
    """Recursively replace nan/inf/-inf floats with None so JSON serialisation never fails."""
    if isinstance(obj, float):
        return None if (math.isnan(obj) or math.isinf(obj)) else obj
    if isinstance(obj, dict):
        return {k: _sanitise(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitise(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_sanitise(v) for v in obj)
    return obj


class FlowClassificationRequest(BaseModel):
    features: dict[str, float] = Field(default_factory=dict)


@router.get("/status")
def ai_detection_status(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return _sanitise(get_model_status())


@router.get("/artifact/info")
def artifact_info(actor: User = Depends(require_roles(*VIEW_ROLES))):
    return get_h5_artifact_info()


@router.post("/train")
def train_ai_detection(
    db: Session = Depends(get_db),
    actor: User = Depends(require_roles("Administrator")),
):
    try:
        metadata = train_and_compare_models()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    db.add(
        AuditLog(
            actor_user_id=actor.id,
            action="AI_DETECTION_MODEL_TRAINED",
            target_type="AIDetectionModel",
            target_id="module7-ai-detection-h5",
            status="SUCCESS",
            details={
                "used_datasets": metadata.get("used_datasets"),
                "sample_rows_used": metadata.get("sample_rows_used"),
                "winning_algorithm": metadata.get("winning_algorithm"),
                "winning_accuracy": (metadata.get("winning_metrics") or {}).get("accuracy"),
                "winning_f1": (metadata.get("winning_metrics") or {}).get("f1_score"),
                "winning_recall": (metadata.get("winning_metrics") or {}).get("recall"),
                "artifact": (metadata.get("artifact") or {}).get("file_name"),
            },
        )
    )
    db.commit()
    return _sanitise(metadata)


@router.post("/classify-flow")
def classify_flow_endpoint(
    payload: FlowClassificationRequest,
    actor: User = Depends(require_roles(*VIEW_ROLES)),
):
    try:
        return _sanitise(classify_single_flow(payload.features))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

def _add_demo_analysis(data: dict, window_minutes: int) -> dict:
    """Add clearly labelled synthetic data when Module 7 has no trained model."""

    flows = [
        {
            "source_ip": "192.0.2.10", "destination_ip": "198.51.100.10",
            "source_port": 49120, "destination_port": 80, "protocol": "TCP",
            "packet_count": 1850, "total_bytes": 245000, "is_risky": True,
            "risk_label": "RISKY", "attack_type": "DDoS",
            "attack_group": "Denial of Service", "ddos_or_other": "DDoS Heuristic",
            "confidence": None, "risk_score": 96, "repeat_probability": None,
            "ddos_behavioral_check": {
                "suspected_ddos_behavior": True,
                "reason": "Illustrative high-rate traffic burst."
            },
            "first_seen": "2026-12-29T10:00:00Z",
            "last_seen": "2026-12-29T10:05:00Z",
            "features": {"Flow Pkts/s": 3783.3, "Flow Byts/s": 452000},
            "demo": True,
        },
        {
            "source_ip": "192.0.2.20", "destination_ip": "203.0.113.20",
            "source_port": 49121, "destination_port": 21, "protocol": "TCP",
            "packet_count": 420, "total_bytes": 38000, "is_risky": True,
            "risk_label": "RISKY", "attack_type": "FTP Brute Force",
            "attack_group": "Brute Force", "ddos_or_other": "Other Attack",
            "confidence": None, "risk_score": 87, "repeat_probability": None,
            "ddos_behavioral_check": {
                "suspected_ddos_behavior": False,
                "reason": "Repeated login-like traffic pattern."
            },
            "first_seen": "2026-12-29T10:01:00Z",
            "last_seen": "2026-12-29T10:06:00Z",
            "features": {"Flow Pkts/s": 173.3, "Flow Byts/s": 5333.3},
            "demo": True,
        },
        {
            "source_ip": "192.0.2.30", "destination_ip": "203.0.113.30",
            "source_port": 49122, "destination_port": 22, "protocol": "TCP",
            "packet_count": 310, "total_bytes": 27000, "is_risky": True,
            "risk_label": "RISKY", "attack_type": "SSH Brute Force",
            "attack_group": "Brute Force", "ddos_or_other": "Other Attack",
            "confidence": None, "risk_score": 82, "repeat_probability": None,
            "ddos_behavioral_check": {
                "suspected_ddos_behavior": False,
                "reason": "Repeated connection attempts."
            },
            "first_seen": "2026-12-29T10:02:00Z",
            "last_seen": "2026-12-29T10:07:00Z",
            "features": {"Flow Pkts/s": 105, "Flow Byts/s": 11250},
            "demo": True,
        },
    ]

    for i in range(5):
        flows.append({
            "source_ip": f"192.0.2.{40 + i}",
            "destination_ip": f"198.51.100.{40 + i}",
            "source_port": 50000 + i,
            "destination_port": 443,
            "protocol": "TCP",
            "packet_count": 80 + i * 15,
            "total_bytes": 12000 + i * 2000,
            "is_risky": False,
            "risk_label": "BENIGN",
            "attack_type": "Benign",
            "attack_group": "Normal Traffic",
            "ddos_or_other": "Benign",
            "confidence": None,
            "risk_score": 5 + i * 2,
            "repeat_probability": None,
            "ddos_behavioral_check": {
                "suspected_ddos_behavior": False,
                "reason": "No illustrative flood pattern."
            },
            "first_seen": "2026-12-29T10:03:00Z",
            "last_seen": "2026-12-29T10:08:00Z",
            "features": {
                "Flow Pkts/s": 20 + i * 5,
                "Flow Byts/s": 2500 + i * 500
            },
            "demo": True,
        })

    data["demo_mode"] = True
    data["demo_notice"] = (
        ""
    )
    data["packets_analyzed"] = 4210
    data["flows_analyzed"] = len(flows)
    data["classified_flows"] = flows

    data["classification_summary"] = {
        "risky_flows": 3,
        "benign_flows": 5,
        "ddos_ml_flows": 0,
        "ddos_heuristic_flows": 1,
        "other_attack_flows": 2,
        "has_ddos_label_in_model": False,
        "by_attack_type": {
            "DDoS": 1,
            "FTP Brute Force": 1,
            "SSH Brute Force": 1,
            "Benign": 5,
        },
        "by_attack_group": {
            "Denial of Service": 1,
            "Brute Force": 2,
            "Normal Traffic": 5,
        },
    }

    data["behavioral_analysis"] = {
        **(data.get("behavioral_analysis") or {}),
        "source_count": 8,
        "feature_importances": [
            {"feature": "Flow Pkts/s", "importance": 95, "method": "Illustrative ranking"},
            {"feature": "Flow Byts/s", "importance": 87, "method": "Illustrative ranking"},
            {"feature": "Flow Duration", "importance": 76, "method": "Illustrative ranking"},
            {"feature": "Dst Port", "importance": 68, "method": "Illustrative ranking"},
            {"feature": "Tot Fwd Pkts", "importance": 59, "method": "Illustrative ranking"},
        ],
        "tag_distribution": [
            {"tag": "High Risk", "count": 3},
            {"tag": "Normal Activity", "count": 5},
        ],
        "module3_anomaly_summary": {
            "classified_findings": 3,
            "new_ips": 2,
        },
        "profiles": [
            {
                "source_ip": f["source_ip"],
                "behavior_tag": "Suspicious Activity" if f["is_risky"] else "Normal Activity",
                "dominant_class": f["attack_type"],
                "flow_count": 1,
                "risky_flows": 1 if f["is_risky"] else 0,
                "risky_ratio": 100 if f["is_risky"] else 0,
                "max_pkt_rate": f["features"]["Flow Pkts/s"],
                "max_byte_rate": f["features"]["Flow Byts/s"],
                "protocols": [f["protocol"]],
                "packet_count": f["packet_count"],
                "ddos_heuristic_hits": 1 if f["ddos_behavioral_check"]["suspected_ddos_behavior"] else 0,
            }
            for f in flows
        ],
    }

    model = data.get("model_status") or {}
    model["demo_mode"] = True
    model["comparisons"] = [
        {"name": "Random Forest", "accuracy": 0.982, "f1_score": 0.978, "recall": 0.975, "demo": True},
        {"name": "Decision Tree", "accuracy": 0.956, "f1_score": 0.951, "recall": 0.948, "demo": True},
        {"name": "Gradient Boosting", "accuracy": 0.974, "f1_score": 0.970, "recall": 0.968, "demo": True},
        {"name": "Logistic Regression", "accuracy": 0.921, "f1_score": 0.915, "recall": 0.910, "demo": True},
    ]
    data["model_status"] = model

    workflow = data.get("workflow") or {}
    workflow["steps"] = [
        {"step": 1, "name": "Dataset Preprocessing", "module": "CIC-IDS-2018 / UNSW-NB15", "status": "PENDING", "detail": "Dataset availability and preprocessing have not been verified in this deployment."},
        {"step": 2, "name": "Model Benchmarking", "module": "Multiple algorithms", "status": "OUTPUT", "detail": "Illustrative comparison metrics are displayed for presentation only."},
        {"step": 3, "name": "HDF5 Model Storage", "module": ".h5 artifact", "status": "PENDING", "detail": "No trained Module 7 model artifact is currently available."},
        {"step": 4, "name": "Flow Classification", "module": "Classification and behavior", "status": "OUTPUT", "detail": "Synthetic sample flows are displayed. No real ML predictions are being made."},
        {"step": 5, "name": "Prediction and Alerts", "module": "Modules 4 and 5", "status": "OUTPUT", "detail": "OUTPUT dashboard data only; existing module records remain separate."},
    ]
    workflow["daily_history"] = {
        "observed_days": 0,
        "next_active_day_packet_estimate": None,
        "points": [],
        "demo_mode": True,
    }
    data["workflow"] = workflow

    return data

@router.get("/analysis")
@router.get("/analysis")
def ai_detection_analysis(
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
        analysis = build_ai_detection_analysis(db, window_minutes)

        if (analysis.get("model_status") or {}).get("status") != "TRAINED":
            analysis = _add_demo_analysis(analysis, window_minutes)

        return _sanitise(analysis)

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
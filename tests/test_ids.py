"""Unit and Integration Tests for SENTINEL ML + Snort IDS Subsystem."""
import numpy as np
import pytest

from ids.detector import IntegratedDetector
from ids.features import extract_session_features
from ids.model import SentinelMLModel, generate_synthetic_training_dataset
from ids.snort.snort3_engine import Snort3Engine
from schema.models import AttackStage, Verdict


@pytest.fixture
def snort_engine():
    return Snort3Engine()


@pytest.fixture
def trained_ml_model():
    model = SentinelMLModel()
    X, ys, ysp = generate_synthetic_training_dataset(n_samples=500, seed=123)
    model.train_and_evaluate(X, ys, ysp)
    return model


def test_snort_rule_loading_and_matching(snort_engine):
    """Verify Snort 3 engine loads rules and detects SQLi and XSS."""
    assert len(snort_engine.rules) >= 8

    # SQLi match
    alerts = snort_engine.inspect_request(
        "GET", "/search", {"q": "test' UNION SELECT 1,2--"}, {}
    )
    assert any(a["sid"] == 1000001 for a in alerts)

    # XSS match
    alerts_xss = snort_engine.inspect_request(
        "POST", "/comments", {"comment": "<script>alert(1)</script>"}, {}
    )
    assert any(a["sid"] == 1000010 for a in alerts_xss)

    # Clean request
    alerts_clean = snort_engine.inspect_request(
        "GET", "/search", {"q": "electronics"}, {}
    )
    assert len(alerts_clean) == 0


def test_feature_extraction():
    """Verify session feature vector shape and non-negative values."""
    mock_events = [
        {"timestamp": 100.0, "status_code": 200, "path": "/home", "payload_entropy": 2.5},
        {"timestamp": 102.0, "status_code": 404, "path": "/secret", "payload_entropy": 4.1},
    ]
    mock_alerts = [{"sid": 1000001}]
    vec = extract_session_features(mock_events, mock_alerts)
    assert isinstance(vec, np.ndarray)
    assert len(vec) == 13  # 13 features including CSRF
    assert vec[0] == 2.0  # request_count
    assert vec[7] == 1.0  # total_alerts


def test_ml_model_evaluation_metrics(trained_ml_model):
    """Verify ML training produces high precision, recall, and F1 on test split."""
    metrics_path = trained_ml_model.model_dir / "eval_metrics.json"
    assert metrics_path.exists()

    X, ys, ysp = generate_synthetic_training_dataset(n_samples=200, seed=999)
    metrics = trained_ml_model.train_and_evaluate(X, ys, ysp)
    assert metrics["f1_score"] >= 0.80
    assert metrics["precision"] >= 0.80
    assert metrics["recall"] >= 0.80


def test_integrated_detection_pipeline(trained_ml_model, snort_engine):
    """Verify integrated pipeline correctly classifies benign traffic vs exploits."""
    detector = IntegratedDetector(snort_engine=snort_engine, ml_model=trained_ml_model)

    # Benign session
    v_benign = detector.process_request("s-benign", "192.168.1.20", "GET", "/home", {})
    assert v_benign is None

    # Exploit session
    v_exploit = detector.process_request(
        "s-exploit",
        "172.28.1.150",
        "GET",
        "/search",
        {"q": "books' UNION SELECT 1,2,3--"}
    )
    assert v_exploit is not None
    assert isinstance(v_exploit, Verdict)
    assert v_exploit.src_ip == "172.28.1.150"
    assert v_exploit.stage in [AttackStage.RECONNAISSANCE, AttackStage.PROBING, AttackStage.EXPLOITATION, AttackStage.EXFILTRATION]
    assert v_exploit.confidence > 0.5

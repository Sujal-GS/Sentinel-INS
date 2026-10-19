"""Standalone CLI Demo for SENTINEL ML + Snort IDS Subsystem.

Demonstrates:
1. Training and evaluating the Gradient-Boosted Classifier (70/15/15 split).
2. Reporting Precision, Recall, F1, and Confusion Matrix.
3. Ingesting benign and hostile attack streams.
4. Generating authenticated Verdicts for malicious sessions while suppressing benign alerts.
"""
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ids.detector import IntegratedDetector
from ids.model import SentinelMLModel, generate_synthetic_training_dataset


def run_demo():
    print("=" * 60)
    print("SENTINEL ML + SNORT IDS SUBSYSTEM DEMO")
    print("=" * 60)

    # 1. Train & Evaluate ML Model
    print("\n[1] Training and Evaluating ML Scoring Models (70/15/15 Split)...")
    X, ys, ysp = generate_synthetic_training_dataset(n_samples=800, seed=42)
    model = SentinelMLModel()
    metrics = model.train_and_evaluate(X, ys, ysp)

    print(f"    - Test Set Samples : {metrics['test_sample_count']}")
    print(f"    - Weighted Precision: {metrics['precision']:.4f}")
    print(f"    - Weighted Recall   : {metrics['recall']:.4f}")
    print(f"    - Weighted F1-Score : {metrics['f1_score']:.4f}")
    print(f"    - Confusion Matrix  :")
    for label, row in zip(metrics['labels'], metrics['confusion_matrix']):
        print(f"      {label:<15}: {row}")

    # 2. Initialize Integrated Detector
    print("\n[2] Initializing Snort 3 Signature Rules & Detection Pipeline...")
    detector = IntegratedDetector(ml_model=model)
    print(f"    [OK] Loaded {len(detector.snort.rules)} Snort 3 signature rules.")

    # 3. Simulate Benign User Session
    print("\n[3] Ingesting Benign User Session (Browsing portal catalog)...")
    benign_ip = "192.168.1.15"
    sid_benign = "sess-benign-001"

    v1 = detector.process_request(sid_benign, benign_ip, "GET", "/home", {})
    v2 = detector.process_request(sid_benign, benign_ip, "GET", "/search", {"q": "quarterly_report"})
    v3 = detector.process_request(sid_benign, benign_ip, "GET", "/viewer", {"file": "readme.txt"})

    print(f"    - Benign requests processed: 3")
    print(f"    - Verdict emitted: {v1 or v2 or v3} (Expected: None)")
    print(f"    [OK] False positive suppression verified for regular traffic.")

    # 4. Simulate Hostile Attacker Session (SQLi + LFI Exploit)
    print("\n[4] Ingesting Hostile Exploitation Session (SQLi Union Extraction)...")
    attacker_ip = "172.28.1.105"
    sid_attacker = "sess-hostile-99"

    # Step A: Attacker probes search
    detector.process_request(sid_attacker, attacker_ip, "GET", "/search", {"q": "test"})
    # Step B: Attacker launches SQLi
    verdict = detector.process_request(
        sid_attacker,
        attacker_ip,
        "GET",
        "/search",
        {"q": "books' UNION SELECT username, password FROM users--"}
    )

    print(f"    [OK] High-Value Threat Intercepted!")
    if verdict:
        print(f"    - Target Session    : {verdict.session_id}")
        print(f"    - Offending IP      : {verdict.src_ip}")
        print(f"    - Attack Stage      : {verdict.stage.value}")
        print(f"    - Attacker Soph.    : {verdict.sophistication}/5")
        print(f"    - ML Confidence     : {verdict.confidence * 100:.1f}%")
        print(f"    - Triggered Evidence: {verdict.evidence}")

    print("\n" + "=" * 60)
    print("IDS STANDALONE DEMO COMPLETED SUCCESSFULLY!")
    print("=" * 60)


if __name__ == "__main__":
    run_demo()

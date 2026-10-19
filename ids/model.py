"""SENTINEL ML Scoring Layer.

Trains and evaluates lightweight scikit-learn Gradient-Boosted Classifiers
to predict Attack Stage and Attacker Sophistication from session features.
Includes a rigorous 70/15/15 train/validation/test split and performance evaluation.
"""
from __future__ import annotations

import json
from pathlib import Path
import random
from typing import Dict, List, Tuple
import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from ids.features import FEATURE_NAMES, extract_session_features
from schema.models import AttackStage


STAGE_LABELS = [
    AttackStage.RECONNAISSANCE.value,
    AttackStage.PROBING.value,
    AttackStage.EXPLOITATION.value,
    AttackStage.EXFILTRATION.value,
]


def generate_synthetic_training_dataset(n_samples: int = 600, seed: int = 42) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Generate realistic training data representing diverse attacker behaviors and benign sessions."""
    rng = random.Random(seed)
    np_rng = np.random.RandomState(seed)

    X_list = []
    y_stage_list = []
    y_soph_list = []

    for _ in range(n_samples):
        cat = rng.choice(["benign", "script_kiddie", "scanner", "stealthy", "exfiltration"])

        if cat == "benign":
            req_count = rng.randint(2, 20)
            duration = rng.uniform(5.0, 120.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(1.5, 3.2)
            max_entropy = avg_entropy + rng.uniform(0.1, 0.5)
            error_ratio = rng.uniform(0.0, 0.1)
            unique_paths = rng.uniform(0.4, 0.9)
            total_alerts = 0
            sqli = 0
            xss = 0
            rfi = 0
            recon = 0
            stage = AttackStage.RECONNAISSANCE.value
            sophistication = 1

        elif cat == "script_kiddie":
            req_count = rng.randint(15, 60)
            duration = rng.uniform(2.0, 15.0)  # fast burst
            req_rate = req_count / duration
            avg_entropy = rng.uniform(2.8, 4.2)
            max_entropy = avg_entropy + rng.uniform(0.5, 1.2)
            error_ratio = rng.uniform(0.4, 0.8)
            unique_paths = rng.uniform(0.2, 0.5)
            recon = rng.randint(2, 5)
            sqli = rng.randint(1, 4)
            xss = rng.randint(0, 3)
            rfi = 0
            total_alerts = recon + sqli + xss + rfi
            stage = AttackStage.PROBING.value
            sophistication = 1

        elif cat == "scanner":
            req_count = rng.randint(40, 150)
            duration = rng.uniform(10.0, 60.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(3.2, 4.6)
            max_entropy = avg_entropy + rng.uniform(0.4, 1.0)
            error_ratio = rng.uniform(0.3, 0.7)
            unique_paths = rng.uniform(0.5, 0.9)
            recon = rng.randint(3, 8)
            sqli = rng.randint(2, 6)
            xss = rng.randint(2, 5)
            rfi = rng.randint(1, 4)
            total_alerts = recon + sqli + xss + rfi
            stage = AttackStage.PROBING.value
            sophistication = 2

        elif cat == "stealthy":
            req_count = rng.randint(5, 25)
            duration = rng.uniform(60.0, 300.0)  # slow and low
            req_rate = req_count / duration
            avg_entropy = rng.uniform(3.8, 5.1)
            max_entropy = avg_entropy + rng.uniform(0.2, 0.8)
            error_ratio = rng.uniform(0.1, 0.3)
            unique_paths = rng.uniform(0.6, 0.95)
            recon = 0
            sqli = rng.randint(1, 3)
            xss = 0
            rfi = rng.randint(1, 3)
            total_alerts = recon + sqli + xss + rfi
            stage = AttackStage.EXPLOITATION.value
            sophistication = 4

        else:  # exfiltration
            req_count = rng.randint(20, 80)
            duration = rng.uniform(15.0, 90.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(4.0, 5.4)
            max_entropy = avg_entropy + rng.uniform(0.3, 1.0)
            error_ratio = rng.uniform(0.05, 0.25)
            unique_paths = rng.uniform(0.3, 0.7)
            recon = 0
            sqli = rng.randint(3, 7)
            xss = 0
            rfi = rng.randint(2, 5)
            total_alerts = sqli + rfi
            stage = AttackStage.EXFILTRATION.value
            sophistication = 5

        feat = [
            float(req_count),
            float(duration),
            float(req_rate),
            float(avg_entropy),
            float(max_entropy),
            float(error_ratio),
            float(unique_paths),
            float(total_alerts),
            float(sqli),
            float(xss),
            float(rfi),
            float(recon),
        ]

        X_list.append(feat)
        y_stage_list.append(stage)
        y_soph_list.append(sophistication)

    return np.array(X_list, dtype=np.float32), np.array(y_stage_list), np.array(y_soph_list, dtype=np.int32)


class SentinelMLModel:
    """Gradient Boosting classifier for attack stage and sophistication."""

    def __init__(self, model_dir: Optional[Path] = None):
        self.model_dir = model_dir or Path("ids/storage")
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.stage_clf = GradientBoostingClassifier(n_estimators=60, max_depth=3, random_state=42)
        self.soph_clf = GradientBoostingClassifier(n_estimators=40, max_depth=3, random_state=42)
        self.is_trained = False

    def train_and_evaluate(self, X: np.ndarray, y_stage: np.ndarray, y_soph: np.ndarray) -> Dict[str, Any]:
        """Split 70/15/15 into train/validation/test and train both classifiers."""
        # 1. 70% Train, 30% Temp
        X_train, X_temp, ys_train, ys_temp, ysp_train, ysp_temp = train_test_split(
            X, y_stage, y_soph, test_size=0.30, random_state=42, stratify=y_stage
        )
        # 2. Split Temp 50/50 into Validation (15%) and Test (15%)
        X_val, X_test, ys_val, ys_test, ysp_val, ysp_test = train_test_split(
            X_temp, ys_temp, ysp_temp, test_size=0.50, random_state=42, stratify=ys_temp
        )

        # Train models
        self.stage_clf.fit(X_train, ys_train)
        self.soph_clf.fit(X_train, ysp_train)
        self.is_trained = True

        # Evaluate on Test Set
        preds_stage = self.stage_clf.predict(X_test)
        preds_soph = self.soph_clf.predict(X_test)

        precision = precision_score(ys_test, preds_stage, average="weighted", zero_division=0)
        recall = recall_score(ys_test, preds_stage, average="weighted", zero_division=0)
        f1 = f1_score(ys_test, preds_stage, average="weighted", zero_division=0)
        conf_matrix = confusion_matrix(ys_test, preds_stage, labels=STAGE_LABELS).tolist()
        report = classification_report(ys_test, preds_stage, output_dict=True, zero_division=0)

        metrics = {
            "test_sample_count": len(X_test),
            "precision": round(float(precision), 4),
            "recall": round(float(recall), 4),
            "f1_score": round(float(f1), 4),
            "confusion_matrix": conf_matrix,
            "labels": STAGE_LABELS,
            "classification_report": report,
        }

        # Save models to storage
        self.save()
        with open(self.model_dir / "eval_metrics.json", "w", encoding="utf-8") as f:
            json.dump(metrics, f, indent=2)

        return metrics

    def predict(self, feature_vector: np.ndarray) -> Tuple[str, int, float]:
        """Score a session feature vector: returns (stage, sophistication, confidence)."""
        if not self.is_trained:
            self.load_or_train()

        vec = feature_vector.reshape(1, -1)
        pred_stage = self.stage_clf.predict(vec)[0]
        probs = self.stage_clf.predict_proba(vec)[0]
        confidence = float(np.max(probs))

        pred_soph = int(self.soph_clf.predict(vec)[0])
        return str(pred_stage), pred_soph, round(confidence, 3)

    def save(self):
        joblib.dump(self.stage_clf, self.model_dir / "stage_clf.joblib")
        joblib.dump(self.soph_clf, self.model_dir / "soph_clf.joblib")

    def load_or_train(self):
        stage_path = self.model_dir / "stage_clf.joblib"
        soph_path = self.model_dir / "soph_clf.joblib"
        if stage_path.exists() and soph_path.exists():
            self.stage_clf = joblib.load(stage_path)
            self.soph_clf = joblib.load(soph_path)
            self.is_trained = True
        else:
            X, ys, ysp = generate_synthetic_training_dataset()
            self.train_and_evaluate(X, ys, ysp)

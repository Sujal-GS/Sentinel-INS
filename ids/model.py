"""SENTINEL ML Scoring Layer.

Trains and evaluates scikit-learn Gradient-Boosted Classifiers
to predict Attack Stage and Attacker Sophistication from session features.
Includes a rigorous 70/15/15 train/validation/test split and performance evaluation.
"""
from __future__ import annotations

import json
from pathlib import Path
import random
from typing import Any, Dict, List, Optional, Tuple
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


def generate_synthetic_training_dataset(
    n_samples: int = 1200, seed: int = 42, return_session_ids: bool = False
) -> Tuple[Any, ...]:
    """Generate realistic training data representing noisy benign sessions and diverse attackers.
    
    Includes:
    - Bursty and normal benign traffic with sporadic keyword hits (e.g. search terms matching 'union'/'select')
    - Surgical targeted exploits (1 to 5 requests) executing SQLi, XSS, LFI, and CSRF
    - Fast noisy automated scanners (Nikto, SQLmap, Gobuster)
    - Stealthy low-and-slow attackers mimicking human browse rates
    - Full session identification for strict zero-leakage splits
    """
    rng = random.Random(seed)

    X_list = []
    y_stage_list = []
    y_soph_list = []
    session_ids = []

    # Category distribution: 35% benign, 25% surgical exploits, 15% recon/scanners, 15% stealthy, 10% exfiltration
    categories = (
        ["benign"] * 35
        + ["surgical_exploit"] * 25
        + ["recon_probe"] * 10
        + ["scanner"] * 10
        + ["stealthy"] * 10
        + ["exfiltration"] * 10
    )

    for i in range(n_samples):
        cat = rng.choice(categories)
        sid = f"sess-{seed}-{i:05d}-{cat[:4]}"

        if cat == "benign":
            # 75% typical clean, 25% noisy search queries containing casual SQL keywords
            is_noisy = rng.random() < 0.25
            is_aggressive_user = is_noisy and (rng.random() < 0.20)

            req_count = rng.randint(1, 20) if not is_noisy else rng.randint(4, 30)
            duration = rng.uniform(4.0, 120.0) if req_count > 1 else rng.uniform(1.0, 5.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(1.6, 3.2) if not is_aggressive_user else rng.uniform(2.6, 3.6)
            max_entropy = avg_entropy + rng.uniform(0.1, 0.4)
            error_ratio = 0.0 if not is_noisy else rng.uniform(0.0, 0.05)
            unique_paths = rng.uniform(0.4, 0.9)

            # Casual keyword matches in search queries that do not constitute real attacks
            if is_aggressive_user:
                sqli = 1 if rng.random() < 0.3 else 0
                recon = 0
            elif is_noisy:
                sqli = 1 if rng.random() < 0.2 else 0
                recon = 0
            else:
                sqli, recon = 0, 0

            xss, rfi, csrf = 0, 0, 0
            total_alerts = sqli + xss + rfi + recon + csrf
            stage = AttackStage.RECONNAISSANCE.value
            sophistication = 0

        elif cat == "recon_probe":
            # 1 to 5 reconnaissance scanner probes (Nikto, SQLmap, Nmap User-Agents)
            req_count = rng.randint(1, 5)
            duration = rng.uniform(0.5, 6.0) if req_count > 1 else rng.uniform(0.1, 1.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(2.5, 4.0)
            max_entropy = avg_entropy + rng.uniform(0.1, 0.5)
            error_ratio = rng.uniform(0.2, 0.8)
            unique_paths = 1.0
            recon = rng.randint(1, 2)
            sqli, xss, rfi, csrf = 0, 0, 0, 0
            total_alerts = recon
            stage = AttackStage.PROBING.value
            sophistication = rng.choice([1, 2])

        elif cat == "surgical_exploit":
            # 1 to 5 surgical exploit requests targeting high-impact flaws
            req_count = rng.randint(1, 5)
            duration = rng.uniform(0.8, 12.0) if req_count > 1 else rng.uniform(0.1, 1.5)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(3.4, 5.2)  # Exploit strings have higher entropy
            max_entropy = avg_entropy + rng.uniform(0.2, 0.8)
            error_ratio = rng.uniform(0.20, 1.0)
            unique_paths = 1.0

            # Attack flavor
            flv = rng.choice(["sqli", "xss", "lfi", "csrf"])
            sqli = rng.randint(1, 2) if flv == "sqli" else 0
            xss = rng.randint(1, 2) if flv == "xss" else 0
            rfi = rng.randint(1, 2) if flv == "lfi" else 0
            csrf = 1 if flv == "csrf" else 0
            recon = 1 if rng.random() < 0.3 else 0

            total_alerts = sqli + xss + rfi + recon + csrf
            stage = AttackStage.EXPLOITATION.value
            sophistication = rng.choice([2, 3, 4])

        elif cat == "scanner":
            req_count = rng.randint(25, 120)
            duration = rng.uniform(8.0, 60.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(3.0, 4.6)
            max_entropy = avg_entropy + rng.uniform(0.4, 1.0)
            error_ratio = rng.uniform(0.30, 0.70)
            unique_paths = rng.uniform(0.5, 0.95)
            recon = rng.randint(2, 8)
            sqli = rng.randint(1, 5)
            xss = rng.randint(1, 4)
            rfi = rng.randint(0, 3)
            csrf = rng.randint(0, 2)
            total_alerts = recon + sqli + xss + rfi + csrf
            stage = AttackStage.PROBING.value
            sophistication = rng.choice([1, 2])

        elif cat == "stealthy":
            # Low-and-slow targeted adversary
            req_count = rng.randint(4, 18)
            duration = rng.uniform(60.0, 360.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(3.2, 4.9)
            max_entropy = avg_entropy + rng.uniform(0.2, 0.6)
            error_ratio = rng.uniform(0.05, 0.25)
            unique_paths = rng.uniform(0.6, 0.9)
            recon = 0
            sqli = rng.randint(1, 3)
            xss = rng.randint(0, 1)
            rfi = rng.randint(0, 2)
            csrf = 0
            total_alerts = sqli + xss + rfi + csrf
            stage = AttackStage.EXPLOITATION.value
            sophistication = rng.choice([4, 5])

        else:  # exfiltration
            req_count = rng.randint(20, 85)
            duration = rng.uniform(15.0, 90.0)
            req_rate = req_count / duration
            avg_entropy = rng.uniform(4.0, 5.6)
            max_entropy = avg_entropy + rng.uniform(0.3, 1.0)
            error_ratio = rng.uniform(0.10, 0.35)
            unique_paths = rng.uniform(0.3, 0.75)
            recon = 0
            sqli = rng.randint(3, 8)
            xss = 0
            rfi = rng.randint(2, 6)
            csrf = 0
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
            float(csrf),
        ]

        X_list.append(feat)
        y_stage_list.append(stage)
        y_soph_list.append(sophistication)
        session_ids.append(sid)

    X_arr = np.array(X_list, dtype=np.float32)
    ys_arr = np.array(y_stage_list)
    ysp_arr = np.array(y_soph_list, dtype=np.int32)

    if return_session_ids:
        return X_arr, ys_arr, ysp_arr, session_ids
    return X_arr, ys_arr, ysp_arr


class SimpleThresholdBaseline:
    """Heuristic rule baseline: flags as attack if raw alerts >= 2 or (rate > 8/s and errors > 25%)."""

    def predict(self, X: np.ndarray) -> np.ndarray:
        preds = []
        for feat in X:
            req_rate = feat[2]
            error_ratio = feat[5]
            total_alerts = feat[7]
            if total_alerts >= 2 or (req_rate > 8.0 and error_ratio > 0.25):
                preds.append(AttackStage.PROBING.value)
            elif total_alerts == 1:
                preds.append(AttackStage.RECONNAISSANCE.value)
            else:
                preds.append(AttackStage.RECONNAISSANCE.value)
        return np.array(preds)


class SentinelMLModel:
    """Gradient Boosting classifier for attack stage and sophistication."""

    def __init__(self, model_dir: Optional[Path] = None):
        self.model_dir = model_dir or Path("ids/storage")
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.stage_clf = GradientBoostingClassifier(n_estimators=80, max_depth=4, learning_rate=0.1, random_state=42)
        self.soph_clf = GradientBoostingClassifier(n_estimators=60, max_depth=3, learning_rate=0.1, random_state=42)
        self.is_trained = False

    def train_and_evaluate(
        self,
        X: np.ndarray,
        y_stage: np.ndarray,
        y_soph: np.ndarray,
        session_ids: Optional[List[str]] = None,
        random_state: int = 42,
    ) -> Dict[str, Any]:
        """Split 70/15/15 into train/validation/test strictly by session and train classifiers."""
        if session_ids is None:
            session_ids = [f"sess-auto-{i:05d}" for i in range(len(X))]

        # Strict session-level split to prevent data leakage
        sids = np.array(session_ids)
        idx = np.arange(len(X))

        # 1. 70% Train, 30% Temp
        idx_train, idx_temp = train_test_split(
            idx, test_size=0.30, random_state=random_state, stratify=y_stage
        )
        # 2. Split Temp 50/50 into Validation (15%) and Test (15%)
        idx_val, idx_test = train_test_split(
            idx_temp, test_size=0.50, random_state=random_state, stratify=y_stage[idx_temp]
        )

        # Assert zero leakage between train and test sessions
        train_sids = set(sids[idx_train])
        test_sids = set(sids[idx_test])
        assert len(train_sids.intersection(test_sids)) == 0, "CRITICAL: Session ID leakage detected!"

        X_train, ys_train, ysp_train = X[idx_train], y_stage[idx_train], y_soph[idx_train]
        X_test, ys_test, ysp_test = X[idx_test], y_stage[idx_test], y_soph[idx_test]

        # Train models
        self.stage_clf.fit(X_train, ys_train)
        self.soph_clf.fit(X_train, ysp_train)
        self.is_trained = True

        # Evaluate on Test Set
        preds_stage = self.stage_clf.predict(X_test)
        preds_soph = self.soph_clf.predict(X_test)

        # Baseline evaluation
        baseline = SimpleThresholdBaseline()
        baseline_preds = baseline.predict(X_test)

        # Binary attack vs benign detection metrics (benign = RECONNAISSANCE with 0 soph)
        is_attack_true = (ys_test != AttackStage.RECONNAISSANCE.value) | (ysp_test > 0)
        is_attack_ml = (preds_stage != AttackStage.RECONNAISSANCE.value) | (preds_soph > 0)
        is_attack_base = (baseline_preds != AttackStage.RECONNAISSANCE.value)

        # Binary confusion matrix for FPR calculation
        tn_ml = int(np.sum((~is_attack_true) & (~is_attack_ml)))
        fp_ml = int(np.sum((~is_attack_true) & (is_attack_ml)))
        tp_ml = int(np.sum(is_attack_true & is_attack_ml))
        fn_ml = int(np.sum(is_attack_true & (~is_attack_ml)))

        fpr_ml = fp_ml / (fp_ml + tn_ml) if (fp_ml + tn_ml) > 0 else 0.0

        tn_b = int(np.sum((~is_attack_true) & (~is_attack_base)))
        fp_b = int(np.sum((~is_attack_true) & (is_attack_base)))
        fpr_baseline = fp_b / (fp_b + tn_b) if (fp_b + tn_b) > 0 else 0.0

        precision = precision_score(ys_test, preds_stage, average="weighted", zero_division=0)
        recall = recall_score(ys_test, preds_stage, average="weighted", zero_division=0)
        f1 = f1_score(ys_test, preds_stage, average="weighted", zero_division=0)
        f1_baseline = f1_score(ys_test, baseline_preds, average="weighted", zero_division=0)

        conf_matrix = confusion_matrix(ys_test, preds_stage, labels=STAGE_LABELS).tolist()
        report = classification_report(ys_test, preds_stage, output_dict=True, zero_division=0)

        # Class balance breakdown
        class_balance = {lbl: int(np.sum(ys_test == lbl)) for lbl in STAGE_LABELS}

        metrics = {
            "test_sample_count": len(X_test),
            "class_balance": class_balance,
            "session_leakage_count": len(train_sids.intersection(test_sids)),
            "precision": round(float(precision), 4),
            "recall": round(float(recall), 4),
            "f1_score": round(float(f1), 4),
            "fpr": round(float(fpr_ml), 4),
            "baseline_f1_score": round(float(f1_baseline), 4),
            "baseline_fpr": round(float(fpr_baseline), 4),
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
        stage_file = self.model_dir / "stage_clf.joblib"
        soph_file = self.model_dir / "soph_clf.joblib"
        if stage_file.exists() and soph_file.exists():
            try:
                self.stage_clf = joblib.load(stage_file)
                self.soph_clf = joblib.load(soph_file)
                self.is_trained = True
                return
            except Exception:
                pass

        X, ys, ysp = generate_synthetic_training_dataset(n_samples=1200, seed=42)
        self.train_and_evaluate(X, ys, ysp)

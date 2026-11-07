# SENTINEL Intrusion Detection Subsystem: Snort-Compatible Rule Engine (Python Emulation) + ML Scoring

**Lead Engineer:** Vagish N Kora  
**Course Unit:** Network Intrusion Detection Systems (Snort, Signatures & Anomaly Detection) (INS CB2102-1)

---

## 1. Overview & Architecture

The SENTINEL IDS subsystem pairs Snort signature rules with a lightweight scikit-learn Gradient-Boosted scoring layer.

> **Execution Note (Python Emulation):**  
> To run portably across standard host environments without requiring native `libdaq` C-bindings or privileged packet sniffers, the signature engine parses standard Snort rules (`ids/snort/rules/sentinel.rules`) using a high-fidelity Python rule matcher (`ids/snort/snort3_engine.py`) producing standard Snort alert dictionaries.

### Two-Tier Detection Logic:
1. **Primary Signature Layer (Snort-Compatible Engine):**
   - Rules in `ids/snort/rules/sentinel.rules` detect known exploit primitives (SQLi UNION SELECT, auth bypass, XSS `<script>`, path traversal `../`, scanner User-Agents).
   - Fast, deterministic pattern recognition.
2. **Behavioral ML Scoring Layer (Scikit-Learn):**
   - Extracts 12 per-session features (request frequency, duration, Shannon entropy mean/variance, HTTP error ratio, distinct paths, signature match counts).
   - Predicts:
     - **Attack Stage:** `RECONNAISSANCE`, `PROBING`, `EXPLOITATION`, `EXFILTRATION`.
     - **Attacker Sophistication:** Scale `1` (automated crawler) to `5` (evasive manual attacker).
   - Suppresses low-value alerts while prioritizing active exploitation.
   - Evaluated using 70/15/15 train/validation/test split with precision, recall, F1, and confusion matrix logging.

---

## 2. Running Standalone Demo & Tests

```bash
# Run standalone IDS demo (model training, evaluation & threat interception)
python ids/demo_ids.py

# Run unit tests for IDS
pytest tests/test_ids.py -v
```

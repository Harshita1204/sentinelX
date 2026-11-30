"""Hybrid decision engine: rules + ML classifier + anomaly detector.

Decision policy (per peer, every evaluation tick):
  1. ML classifier says attack with confidence >= ML_CONFIDENCE  -> BLOCK (named attack)
  2. Isolation Forest says "unlike any normal traffic"            -> BLOCK (unknown anomaly)
  3. Only the fixed rule fires, ML says normal                    -> ALERT, not blocked
  4. Model file missing                                           -> rules alone decide
"""
import logging
import os

import joblib
import numpy as np

from features import FEATURES

log = logging.getLogger()

SCAN_PORTS = int(os.getenv("SCAN_PORTS", "15"))
FLOOD_SYNS = int(os.getenv("FLOOD_SYNS", "200"))
ML_CONFIDENCE = float(os.getenv("ML_CONFIDENCE", "0.7"))
ANOMALY_MIN_PKTS = int(os.getenv("ANOMALY_MIN_PKTS", "30"))


def rule_check(f: dict) -> str | None:
    """The classic signature rules (fast, simple, easy to evade)."""
    if f["syn_in"] >= FLOOD_SYNS:
        return "syn_flood"
    if f["dports"] >= SCAN_PORTS and f["syn_ratio"] >= 0.5:
        return "port_scan"
    return None


class Detector:
    def __init__(self, path: str):
        self.ml = False
        self.meta = {}
        try:
            bundle = joblib.load(path)
            if bundle["features"] != FEATURES:
                raise ValueError("model was trained on a different feature set — retrain")
            self.clf, self.iso = bundle["clf"], bundle["iso"]
            self.iso_threshold = bundle["iso_threshold"]
            self.classes = list(self.clf.classes_)
            self.meta = bundle.get("meta", {})
            self.ml = True
            log.info("ML model loaded: %s", self.meta)
        except FileNotFoundError:
            log.warning("no model at %s — running RULES ONLY (train with ml/train.sh)", path)
        except Exception as exc:  # noqa: BLE001
            log.error("could not load model (%s) — running RULES ONLY", exc)

    def describe(self) -> dict:
        if not self.ml:
            return {"mode": "rules only", "ml": False}
        return {"mode": "hybrid: rules + RandomForest + IsolationForest", "ml": True, **self.meta}

    def evaluate(self, peers: dict[str, dict]) -> dict[str, dict]:
        """Return {peer: verdict} for peers that need action."""
        if not peers:
            return {}
        names = list(peers)
        rules = {p: rule_check(peers[p]) for p in names}

        if not self.ml:
            return {p: {"kind": r, "block": True, "detected_by": ["Rule"],
                        "confidence": None, "rule": r}
                    for p, r in rules.items() if r}

        X = np.array([[peers[p][k] for k in FEATURES] for p in names], dtype=float)
        proba = self.clf.predict_proba(X)
        iso_scores = self.iso.decision_function(X)

        out = {}
        for i, p in enumerate(names):
            best = int(np.argmax(proba[i]))
            label, conf = self.classes[best], float(proba[i][best])
            anomalous = iso_scores[i] < self.iso_threshold and peers[p]["pkts_in"] >= ANOMALY_MIN_PKTS
            rule = rules[p]
            v = {"confidence": round(conf, 3), "ml_label": label,
                 "anomaly_score": round(float(iso_scores[i]), 4), "rule": rule}

            if label != "normal" and conf >= ML_CONFIDENCE:
                by = [f"ML classifier {conf:.0%}"]
                if rule == label:
                    by.append("Rule")
                if anomalous:
                    by.append("Anomaly")
                out[p] = {**v, "kind": label, "block": True, "detected_by": by}
            elif anomalous:
                out[p] = {**v, "kind": "anomaly", "block": True,
                          "detected_by": ["Anomaly detector"]}
            elif rule:
                out[p] = {**v, "kind": "rule_overruled", "block": False,
                          "detected_by": ["Rule"]}
        return out

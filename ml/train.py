"""Train the sentinelX hybrid ML models from ml/data/*.csv.

1. RandomForest classifier   -> names KNOWN attacks (normal / port_scan / syn_flood)
2. IsolationForest (normal)  -> flags traffic unlike anything normal = UNKNOWN attacks

Evaluation uses grouped cross-validation: rows from the same recorded scenario
never appear in both train and test, so the scores are not inflated by
near-duplicate rows.
"""
import csv
import glob
import json
import time
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer

from features import FEATURES

ANOMALY_MIN_PKTS = 30   # keep in sync with docker-compose.yml
ISO_PERCENTILE = 0.5    # ~0.5% of normal windows score below the threshold

ML = Path(__file__).parent
OUT = ML / "models"
OUT.mkdir(exist_ok=True)

rows = []
for path in sorted(glob.glob(str(ML / "data" / "*.csv"))):
    with open(path) as fh:
        rows += list(csv.DictReader(fh))
if not rows:
    raise SystemExit("no data in ml/data/ — run ml/collect.sh first")

X = np.array([[float(r[f]) for f in FEATURES] for r in rows])
y = np.array([r["label"] for r in rows])
groups = np.array([r["group"] for r in rows])
print(f"rows: {len(rows)}  classes: {dict(Counter(y.tolist()))}  scenarios: {len(set(groups))}")


def make_clf():
    return make_pipeline(
        FunctionTransformer(np.log1p),
        RandomForestClassifier(n_estimators=200, max_depth=12, min_samples_leaf=2,
                               class_weight="balanced", random_state=42, n_jobs=-1),
    )


# ---- honest evaluation: whole scenarios held out ----
cv = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)
pred = cross_val_predict(make_clf(), X, y, groups=groups, cv=cv)
labels = sorted(set(y.tolist()))
report = classification_report(y, pred, labels=labels, digits=3)
cm = confusion_matrix(y, pred, labels=labels)
report_dict = classification_report(y, pred, labels=labels, output_dict=True)
print(report)

# ---- final models on all data ----
clf = make_clf().fit(X, y)
iso = make_pipeline(
    FunctionTransformer(np.log1p),
    IsolationForest(n_estimators=200, contamination="auto", random_state=42),
).fit(X[y == "normal"])
# Live, the anomaly check only runs on conversations with >= ANOMALY_MIN_PKTS packets,
# so calibrate the threshold on those (tiny 2-packet pings would otherwise set it).
big = X[:, FEATURES.index("pkts_in")] >= ANOMALY_MIN_PKTS
normal_scores = iso.decision_function(X[(y == "normal") & big])
iso_threshold = float(np.percentile(normal_scores, ISO_PERCENTILE))
attack_flagged = float(np.mean(iso.decision_function(X[(y != "normal") & big]) < iso_threshold))

importances = sorted(zip(FEATURES, clf[-1].feature_importances_), key=lambda t: -t[1])

meta = {
    "trained_at": time.strftime("%Y-%m-%d %H:%M"),
    "rows": len(rows),
    "scenarios": len(set(groups)),
    "classes": labels,
    "cv_macro_f1": round(report_dict["macro avg"]["f1-score"], 3),
    "cv_accuracy": round(report_dict["accuracy"], 3),
    "iso_threshold": iso_threshold,
    "iso_flags_known_attacks": round(attack_flagged, 3),
}
joblib.dump({"clf": clf, "iso": iso, "iso_threshold": iso_threshold,
             "features": FEATURES, "meta": meta}, OUT / "sentinel_model.joblib")
(OUT / "meta.json").write_text(json.dumps(meta, indent=2))

cm_lines = ["| actual \\ predicted | " + " | ".join(labels) + " |",
            "|---" * (len(labels) + 1) + "|"]
cm_lines += [f"| **{l}** | " + " | ".join(str(v) for v in row) + " |" for l, row in zip(labels, cm)]
(OUT / "report.md").write_text(f"""# sentinelX model report

Trained {meta['trained_at']} on **{meta['rows']} rows** from **{meta['scenarios']} recorded scenarios**
(class counts: {dict(Counter(y.tolist()))}).

## Random Forest classifier — grouped 3-fold cross-validation
Whole scenarios are held out per fold, so the model is tested on runs it never saw.

```
{report}```

### Confusion matrix
{chr(10).join(cm_lines)}

## Isolation Forest (trained on normal traffic only)
- Threshold: {iso_threshold:.4f} ({ISO_PERCENTILE} percentile of normal windows with >= {ANOMALY_MIN_PKTS} packets)
- Share of known-attack rows it flags as anomalous **without ever seeing attacks**: **{attack_flagged:.1%}**
- Caveat: it only knows the kinds of normal traffic it was trained on. In a test that held out a
  whole normal traffic *type*, ~19% of those windows looked anomalous. That is why the
  classifier decides first and the anomaly detector only covers what the classifier calls normal.

## Most important features
{chr(10).join(f'- `{n}` — {v:.3f}' for n, v in importances[:8])}
""")
print(f"saved {OUT / 'sentinel_model.joblib'}")
print(f"isolation forest flags {attack_flagged:.1%} of known attacks as anomalous")
print("top features:", ", ".join(n for n, _ in importances[:5]))

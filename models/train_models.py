"""
Train and compare 3 classifiers on the flow CSV  (CYBER-N201 Blue Project 03)

  A: Logistic Regression  (simple linear baseline)
  B: Random Forest        (tree ensemble)
  C: Gradient Boosting    (boosted trees)

Usage:
  python train_models.py --data data/flows.csv --out results
Outputs in results/: metrics.csv, confusion_matrices.png, model_comparison.png,
feature_importance.png, misclassified.csv
"""
import argparse
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

MODELS = {
    "LogisticRegression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
    "RandomForest": RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42),
    "GradientBoosting": HistGradientBoostingClassifier(random_state=42),
}

p = argparse.ArgumentParser()
p.add_argument("--data", default="data/flows.csv")
p.add_argument("--out", default="results")
a = p.parse_args()
os.makedirs(a.out, exist_ok=True)

df = pd.read_csv(a.data)
# IPs/ports/pcap name are metadata: using them would let the model "cheat"
# (e.g. learn "port 8080 = malicious") instead of learning traffic behaviour.
feature_cols = [c for c in df.columns if not c.startswith("meta_") and c != "label"]
X, y = df[feature_cols], df["label"]
X_tr, X_te, y_tr, y_te, meta_tr, meta_te = train_test_split(
    X, y, df.filter(like="meta_"), test_size=0.3, stratify=y, random_state=42)
print(f"train={len(X_tr)}  test={len(X_te)}  features={len(feature_cols)}")

rows, preds = [], {}
for name, model in MODELS.items():
    model.fit(X_tr, y_tr)
    pr = model.predict(X_te)
    preds[name] = pr
    rows.append({"model": name,
                 "accuracy": accuracy_score(y_te, pr),
                 "precision": precision_score(y_te, pr, zero_division=0),
                 "recall": recall_score(y_te, pr, zero_division=0),
                 "f1": f1_score(y_te, pr, zero_division=0)})
metrics = pd.DataFrame(rows).set_index("model").round(3)
metrics.to_csv(os.path.join(a.out, "metrics.csv"))
print("\n", metrics.to_string())

# Confusion matrices
fig, axes = plt.subplots(1, len(MODELS), figsize=(5 * len(MODELS), 4))
for ax, (name, pr) in zip(axes, preds.items()):
    ConfusionMatrixDisplay.from_predictions(y_te, pr, display_labels=["benign", "malicious"],
                                            ax=ax, colorbar=False, cmap="Blues")
    ax.set_title(name)
plt.tight_layout()
plt.savefig(os.path.join(a.out, "confusion_matrices.png"), dpi=150)

# Model comparison bar chart
plt.close("all")
metrics[["precision", "recall", "f1"]].plot.bar(figsize=(8, 4), ylim=(0, 1.05), rot=0)
plt.title("Model comparison (test set)")
plt.tight_layout()
plt.savefig(os.path.join(a.out, "model_comparison.png"), dpi=150)

# Early explainability preview: Random Forest feature importance
rf = MODELS["RandomForest"]
imp = pd.Series(rf.feature_importances_, index=feature_cols).sort_values()
plt.close("all")
plt.figure(figsize=(7, 5))
imp.tail(15).plot.barh()
plt.title("Random Forest - top 15 feature importances")
plt.tight_layout()
plt.savefig(os.path.join(a.out, "feature_importance.png"), dpi=150)

# Misclassified flows of the best model (for the 'why was this wrong' analysis)
best = metrics["f1"].idxmax()
wrong = meta_te[preds[best] != y_te.values].copy()
wrong["true_label"] = y_te[preds[best] != y_te.values]
wrong.to_csv(os.path.join(a.out, "misclassified.csv"), index=False)
print(f"\nBest by F1: {best}  ({len(wrong)} misclassified flows -> misclassified.csv)")
print(f"Charts saved in {a.out}/")

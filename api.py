from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

BASE = Path(__file__).parent
bundle = joblib.load(BASE / "results" / "best_model.joblib")
model, FEATURES, THR = bundle["model"], bundle["features"], float(bundle["threshold"])

# typical benign value per feature (used to explain a score)
_train = pd.read_csv(BASE / "data" / "train_strat.csv")
BENIGN_MEDIAN = _train.loc[_train["label"] == 0, FEATURES].median()

app = FastAPI(title="Blue03 flow scoring API")


class Flow(BaseModel):
    features: dict[str, float]


def _logit(p):
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


@app.get("/health")
def health():
    return {"status": "ok", "model": bundle["name"],
            "threshold": THR, "n_features": len(FEATURES)}


@app.post("/score")
def score(flow: Flow):
    missing = [f for f in FEATURES if f not in flow.features]
    if missing:
        raise HTTPException(status_code=422, detail={"missing_features": missing})

    x = pd.DataFrame([[flow.features[f] for f in FEATURES]], columns=FEATURES)
    p = float(model.predict_proba(x)[0, 1])

    # one variant per feature, with that feature set to its benign median
    variants = pd.concat([x] * len(FEATURES), ignore_index=True)
    for i, f in enumerate(FEATURES):
        variants.loc[i, f] = BENIGN_MEDIAN[f]
    effect = _logit(p) - _logit(model.predict_proba(variants)[:, 1])

    top = np.argsort(-np.abs(effect))[:3]
    reasons = [{"feature": FEATURES[i],
                "value": float(x.iloc[0][FEATURES[i]]),
                "benign_median": float(BENIGN_MEDIAN[FEATURES[i]]),
                "effect_logodds": round(float(effect[i]), 2)} for i in top]

    return {"score": round(p, 4), "is_bot": p >= THR,
            "threshold": THR, "top_reasons": reasons}

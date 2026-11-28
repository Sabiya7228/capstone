"""
detection/triage_model.py
Supervised incident-triage model trained on the Microsoft GUIDE dataset.
Predicts whether a security alert is TruePositive, BenignPositive or FalsePositive.
"""
import json
import os
from datetime import datetime

import joblib
import numpy as np

import config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(ROOT, "model", "triage_model.joblib")
METRICS_PATH = os.path.join(ROOT, "model", "triage_metrics.json")
DEFAULT_TRAIN_CSV = os.path.join(ROOT, "data", "guide_train_sample.csv")
DEFAULT_TEST_CSV = os.path.join(ROOT, "data", "guide_test_sample.csv")

LABEL_COL = "IncidentGrade"
LOW_CARD = ["Category", "EntityType", "EvidenceRole", "SuspicionLevel", "LastVerdict", "OSFamily",
            "OSVersion", "CountryCode", "AntispamDirection", "ResourceType", "Roles"]
MID_CARD = ["DetectorId", "AlertTitle", "OrgId", "State", "City"]
ID_COLS = ["DeviceId", "Sha256", "IpAddress", "Url", "AccountSid", "AccountUpn", "AccountObjectId",
           "AccountName", "DeviceName", "NetworkMessageId", "RegistryKey", "RegistryValueName",
           "RegistryValueData", "ApplicationId", "ApplicationName", "OAuthApplicationId", "FileName",
           "FolderPath", "ResourceIdName"]
CAT_COLS = LOW_CARD + MID_CARD + ["mitre_first"]
NUM_COLS = ["hour", "dow", "n_mitre", "n_known"]
FEATURE_ORDER = CAT_COLS + NUM_COLS
DESCRIBE_FIELDS = ("Category", "EntityType", "EvidenceRole")


def featurize(df, modes):
    """GUIDE-style DataFrame -> model input (columns = FEATURE_ORDER)."""
    import pandas as pd

    X = pd.DataFrame(index=df.index)
    ts = pd.to_datetime(df["Timestamp"], utc=True, errors="coerce") if "Timestamp" in df else None
    X["hour"] = ts.dt.hour.astype(float) if ts is not None else np.nan
    X["dow"] = ts.dt.dayofweek.astype(float) if ts is not None else np.nan

    mitre = df["MitreTechniques"].fillna("") if "MitreTechniques" in df else pd.Series("", index=df.index)
    X["n_mitre"] = mitre.apply(lambda s: len([t for t in str(s).split(";") if t])).astype(float)
    X["mitre_first"] = mitre.str.split(";").str[0].replace("", np.nan).astype(object)

    known = np.zeros(len(df), dtype=float)
    for c in ID_COLS:
        if c in df:
            known += (df[c].values != modes[c]).astype(float)
    X["n_known"] = known

    for c in LOW_CARD + MID_CARD:
        X[c] = df[c].astype(object) if c in df else np.nan
        if c not in df:
            X[c] = X[c].astype(object)
    return X[FEATURE_ORDER]


def _build_pipeline():
    from sklearn.compose import ColumnTransformer
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import OrdinalEncoder

    enc = ColumnTransformer(
        [("cat", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=np.nan,
                                encoded_missing_value=np.nan, max_categories=250, min_frequency=5),
          CAT_COLS)],
        remainder="passthrough")
    mask = [True] * len(CAT_COLS) + [False] * len(NUM_COLS)
    clf = HistGradientBoostingClassifier(
        categorical_features=mask, max_iter=400, learning_rate=0.08, early_stopping=True,
        validation_fraction=0.1, n_iter_no_change=20, class_weight="balanced", random_state=42)
    return Pipeline([("prep", enc), ("model", clf)])


def train(train_csv=DEFAULT_TRAIN_CSV, test_csv=DEFAULT_TEST_CSV, save=True, verbose=True):
    """Fit on the training file, evaluate on the never-seen test file, save everything in one bundle."""
    import pandas as pd
    from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support

    tr = pd.read_csv(train_csv)
    n_raw = len(tr)
    tr = tr.dropna(subset=[LABEL_COL]).reset_index(drop=True)      # unlabelled rows cannot teach anything
    modes = {c: tr[c].mode()[0] for c in ID_COLS}
    pipe = _build_pipeline()
    pipe.fit(featurize(tr, modes), tr[LABEL_COL])
    classes = list(pipe.classes_)

    metrics = {"trained_at": datetime.now().isoformat(timespec="seconds"),
               "algorithm": "HistGradientBoostingClassifier",
               "train_rows": int(len(tr)), "train_rows_dropped_unlabelled": int(n_raw - len(tr)),
               "test_file": None}

    if test_csv and os.path.exists(test_csv):
        te = pd.read_csv(test_csv).dropna(subset=[LABEL_COL]).reset_index(drop=True)
        proba = pipe.predict_proba(featurize(te, modes))
        pred = np.array(classes)[proba.argmax(1)]
        y = te[LABEL_COL].values
        p, r, f, s = precision_recall_fscore_support(y, pred, labels=classes, zero_division=0)
        tp_idx = classes.index("TruePositive")
        hc = (pred == "TruePositive") & (proba[:, tp_idx] >= config.TRIAGE_HIGH_CONFIDENCE)
        metrics.update({
            "test_file": os.path.basename(test_csv), "test_rows": int(len(te)),
            "accuracy": round(float(accuracy_score(y, pred)), 4),
            "macro_f1": round(float(f1_score(y, pred, average="macro")), 4),
            "per_class": {c: {"precision": round(float(p[i]), 4), "recall": round(float(r[i]), 4),
                              "f1": round(float(f[i]), 4), "support": int(s[i])} for i, c in enumerate(classes)},
            "high_confidence_true_positive": {
                "threshold": config.TRIAGE_HIGH_CONFIDENCE, "alerts": int(hc.sum()),
                "precision": round(float((y[hc] == "TruePositive").mean()), 4) if hc.any() else None},
        })
    bundle = {"pipeline": pipe, "modes": modes, "classes": classes, "metrics": metrics}
    if save:
        os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
        joblib.dump(bundle, MODEL_PATH)
        with open(METRICS_PATH, "w") as fh:
            json.dump(metrics, fh, indent=2)
    if verbose:
        print_report(metrics)
    return bundle


def print_report(m):
    print(f"\nTrained on {m['train_rows']} labelled alerts ({m['train_rows_dropped_unlabelled']} unlabelled dropped)")
    if not m.get("test_file"):
        print("(no test file found - no evaluation)")
        return
    print(f"Held-out test ({m['test_file']}, {m['test_rows']} alerts): accuracy {m['accuracy']:.1%}, macro-F1 {m['macro_f1']:.3f}")
    print(f"  {'class':<16}{'precision':>10}{'recall':>9}{'f1':>8}{'support':>9}")
    for c, v in m["per_class"].items():
        print(f"  {c:<16}{v['precision']:>10.3f}{v['recall']:>9.3f}{v['f1']:>8.3f}{v['support']:>9}")
    hc = m["high_confidence_true_positive"]
    print(f"  Critical bar (TruePositive prob >= {hc['threshold']}): {hc['alerts']} alerts, precision {hc['precision']}")


def load():
    """Saved bundle, or None if missing / unreadable (e.g. different scikit-learn version)."""
    if not os.path.exists(MODEL_PATH):
        return None
    try:
        return joblib.load(MODEL_PATH)
    except Exception:
        return None


def load_or_train():
    b = load()
    if b is None and os.path.exists(DEFAULT_TRAIN_CSV):
        try:
            b = train(verbose=False)
        except Exception:
            b = None
    return b


def predict(bundle, alert):
    """Classify ONE GUIDE-style alert (dict of GUIDE column names -> values)."""
    import pandas as pd

    allowed = set(LOW_CARD + MID_CARD + ID_COLS + ["Timestamp", "MitreTechniques"])
    df = pd.DataFrame([{k: v for k, v in alert.items() if k in allowed}])
    proba = bundle["pipeline"].predict_proba(featurize(df, bundle["modes"]))[0]
    probs = {c: float(p) for c, p in zip(bundle["classes"], proba)}
    grade = max(probs, key=probs.get)
    return {"grade": grade, "confidence": probs[grade], "probabilities": probs}
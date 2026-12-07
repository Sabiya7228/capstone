"""ML pipeline: synthetic-trained risk classifier (RF / DT / GB) + Isolation Forest anomaly detection."""
import os, numpy as np, joblib
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, IsolationForest
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models"); os.makedirs(MODEL_DIR, exist_ok=True)
VER = {"SSL 3.0": 0, "TLS 1.0": 1, "TLS 1.1": 2, "TLS 1.2": 3, "TLS 1.3": 4}
PROTO = {"SMTP": 0, "IMAP": 1, "POP3": 2}
LABELS = ["Low Risk", "Medium Risk", "High Risk", "Critical Risk"]
FEATS = ["encrypted", "tls_version", "cipher_strength", "forward_secrecy", "cert_present", "cert_expired", "self_signed",
         "key_bits", "weak_sig", "starttls_fail", "handshake_fail", "cleartext_auth", "downgrade", "protocol"]
SYNTH_NOTE = ("Trained on a SYNTHETIC dataset whose labels come from a documented scoring rule plus 6% label noise. "
              "These metrics show the pipeline works; they do NOT represent real-world detection performance.")

def featurize(s):
    c = (s.get("certs") or [None])[0]
    cs = s.get("cipher_strength")
    return [int(bool(s.get("encrypted"))), VER.get(s.get("tls_version"), -1), 3 if cs is None else cs,
            0 if s.get("forward_secrecy") is False else 1, int(c is not None), int(bool(c and c.get("expired"))),
            int(bool(c and c.get("self_signed"))), (c.get("key_bits") if c else None) or 2048,
            int(bool(c and (c.get("sig_algo") or "") in ("md2", "md5", "sha1"))),
            int(str(s.get("starttls_result") or "").startswith("fail")), int(bool(s.get("handshake_failure"))),
            int(bool(s.get("cleartext_auth"))), int(bool(s.get("downgrade_sentinel"))), PROTO.get(s.get("protocol"), 0)]

def rule_score(f):
    enc, ver, cs, fs, cp, ce, ss, kb, ws, sf, hf, ca, dg, _ = f
    sc = 9 if not enc else {0: 8, 1: 5, 2: 5, 3: 1}.get(ver, 0) + (5 if cs == 0 else 2 if cs == 1 else 0) + (0 if fs else 2)
    sc += 4 * ce + 2 * ss + (4 if cp and kb < 2048 else 0) + 3 * ws + 3 * hf + 4 * sf + 3 * ca + 4 * dg
    return 0 if sc < 3 else 1 if sc < 6 else 2 if sc < 9 else 3

def synth(n=6000, seed=42):
    r = np.random.default_rng(seed); X, y = [], []
    for _ in range(n):
        enc = r.random() > 0.15
        ver = int(r.choice([0, 1, 2, 3, 4], p=[.02, .1, .08, .5, .3])) if enc else -1
        cs = (3 if ver == 4 else int(r.choice([0, 1, 2, 3], p=[.08, .2, .22, .5]))) if enc else 3
        fs = (1 if ver == 4 else int(r.random() < {0: 0, 1: 0, 2: 1, 3: .8}[cs])) if enc else 1
        cp = int(enc and ver != 4 and r.random() < .9)
        f = [int(enc), ver, cs, fs, cp, int(cp and r.random() < .06), int(cp and r.random() < .08),
             int(r.choice([1024, 2048, 3072, 4096, 256], p=[.05, .5, .15, .15, .15])) if cp else 2048,
             int(cp and r.random() < .07), int(not enc and r.random() < .25), int(r.random() < .04),
             int(r.random() < (.3 if not enc else .01)), int(enc and r.random() < .02), int(r.integers(0, 3))]
        lab = rule_score(f)
        if r.random() < .06: lab = int(np.clip(lab + r.choice([-1, 1]), 0, 3))
        X.append(f); y.append(lab)
    return np.array(X), np.array(y)

def train():
    X, y = synth()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=.25, stratify=y, random_state=42)
    cands = {"RandomForest": RandomForestClassifier(200, random_state=42, class_weight="balanced"),
             "DecisionTree": DecisionTreeClassifier(max_depth=8, random_state=42),
             "GradientBoosting": GradientBoostingClassifier(random_state=42)}
    res = {}
    for name, m in cands.items():
        cv = cross_val_score(m, Xtr, ytr, cv=5, scoring="f1_weighted").mean(); m.fit(Xtr, ytr); p = m.predict(Xte)
        pr, rc, f1, _ = precision_recall_fscore_support(yte, p, average="weighted", zero_division=0)
        res[name] = {"cv_f1": round(cv, 4), "accuracy": round(accuracy_score(yte, p), 4), "precision": round(pr, 4),
                     "recall": round(rc, 4), "f1": round(f1, 4), "confusion_matrix": confusion_matrix(yte, p, labels=[0, 1, 2, 3]).tolist()}
    best = max(res, key=lambda k: res[k]["cv_f1"])
    meta = {"selected": best, "candidates": res, "labels": LABELS, "train_size": len(Xtr), "test_size": len(Xte), "note": SYNTH_NOTE,
            "importances": dict(zip(FEATS, map(lambda v: round(float(v), 4), getattr(cands[best], "feature_importances_", []))))}
    joblib.dump({"model": cands[best], "meta": meta}, os.path.join(MODEL_DIR, "risk_model.joblib"))
    return {"model": cands[best], "meta": meta}

def get_model():
    p = os.path.join(MODEL_DIR, "risk_model.joblib")
    return joblib.load(p) if os.path.exists(p) else train()

def score(sessions):
    """Annotate sessions with risk class + anomaly flag. Returns (model_meta, anomaly_note)."""
    bundle = get_model()
    if not sessions: return bundle["meta"], "No sessions."
    X = np.array([featurize(s) for s in sessions], dtype=float)
    P = bundle["model"].predict_proba(X); cls = bundle["model"].classes_
    for s, p in zip(sessions, P):
        k = int(cls[p.argmax()]); s["risk"] = LABELS[k]; s["risk_confidence"] = round(float(p.max()), 3)
    if len(sessions) < 10:
        for s in sessions: s["anomaly"] = None; s["anomaly_score"] = None
        return bundle["meta"], "Anomaly detection needs >= 10 sessions in the dataset; skipped."
    A = np.column_stack([X, np.log1p([s.get("bytes", 0) for s in sessions]), np.log1p([s.get("packets", 0) for s in sessions]),
                         np.log1p([s.get("duration", 0) or 0 for s in sessions]), [len(s.get("certs") or []) for s in sessions]])
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42).fit(A)

    pred, sc = iso.predict(A), iso.decision_function(A)
    for s, pr, v in zip(sessions, pred, sc): s["anomaly"] = bool(pr == -1); s["anomaly_score"] = round(float(v), 4)
    return bundle["meta"], "Isolation Forest fitted on this dataset (unsupervised; flags sessions that differ from the rest of THIS upload, ~5% contamination)."

"""
train_triage.py - train the incident-triage model on the GUIDE dataset.

    python train_triage.py
    python train_triage.py --train data/guide_train_sample.csv --test data/guide_test_sample.csv

Writes model/triage_model.joblib (+ model/triage_metrics.json) and prints the
held-out evaluation. Takes ~10-20 seconds.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detection import triage_model as T  # noqa: E402

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--train", default=T.DEFAULT_TRAIN_CSV, help="labelled training CSV (GUIDE format)")
ap.add_argument("--test", default=T.DEFAULT_TEST_CSV, help="labelled held-out CSV used only for evaluation")
a = ap.parse_args()

if not os.path.exists(a.train):
    sys.exit(f"Training file not found: {a.train}")

T.train(a.train, a.test)
print(f"\nSaved: {T.MODEL_PATH}")
"""Retrain MalvexAI with reviewed feedback. Run: python retrain.py"""
import shutil
import sys
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import f1_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parent
DATASET = ROOT / "dataset" / "validated_dataset.csv"
FEEDBACK = ROOT / "approved_feedback.csv"  # only rows that you have checked
MODEL = ROOT / "models" / "final_malware_model.pkl"
LAST_COUNT = ROOT / "models" / "feedback_count.txt"
MIN_NEW = int(sys.argv[1]) if len(sys.argv) > 1 else 100

if not FEEDBACK.exists():
    sys.exit("No approved_feedback.csv found. Nothing to do.")

old = joblib.load(MODEL)
features = list(joblib.load(ROOT / "models" / "feature_names.pkl"))

extra = pd.read_csv(FEEDBACK).dropna(subset=features + ["legitimate"])
extra = extra[extra["legitimate"].isin([0, 1])]
extra = extra.drop_duplicates("sha256", keep="last")

used = int(LAST_COUNT.read_text()) if LAST_COUNT.exists() else 0
total = len(extra)
if total - used < MIN_NEW:
    sys.exit(f"Only {max(total - used, 0)} new rows; need {MIN_NEW}. Nothing to do.")

# Same cleaning and train/test split as the notebook
df = pd.read_csv(DATASET, low_memory=False)
X, y = df[features], df["legitimate"]
conflicts = y.groupby([X[c] for c in features]).transform("nunique") > 1
X, y = X[~conflicts], y[~conflicts]
groups = pd.MultiIndex.from_frame(X).factorize()[0]
splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
train, test = next(splitter.split(X, y, groups=groups))
X_train, y_train, X_test, y_test = X.iloc[train], y.iloc[train], X.iloc[test], y.iloc[test]


def keys(frame):
    return pd.MultiIndex.from_frame(frame[features].astype(float))


# Feedback must not leak into the test set, and it overrides old training rows
extra = extra[~keys(extra).isin(keys(X_test))]
keep = ~keys(X_train).isin(keys(extra))
X_new = pd.concat([X_train[keep], extra[features]], ignore_index=True)
y_new = np.concatenate([y_train[keep], extra["legitimate"].astype(int)])

print(f"Training on {len(X_new)} rows ({len(extra)} from feedback). Please wait...")
new = clone(old).set_params(n_jobs=-1)
new.fit(X_new, y_new)


def score(model):
    pred = model.predict(X_test)
    return (recall_score(y_test, pred, pos_label=0),
            f1_score(y_test, pred, pos_label=0))


old_recall, old_f1 = score(old)
new_recall, new_f1 = score(new)
print(f"Old model: malware recall {old_recall:.4%}, F1 {old_f1:.4%}")
print(f"New model: malware recall {new_recall:.4%}, F1 {new_f1:.4%}")

# Allow a drop of at most 0.1 percentage points from the current model
if new_recall < old_recall - 0.001 or new_f1 < old_f1 - 0.001:
    sys.exit("New model is worse. Keeping the old model.")

backup = MODEL.with_name(f"backup_{datetime.now():%Y%m%d_%H%M%S}.pkl")
shutil.copy2(MODEL, backup)
joblib.dump(new, MODEL)
LAST_COUNT.write_text(str(total))
print(f"Model updated. Old model saved as {backup.name}. Restart the backend.")
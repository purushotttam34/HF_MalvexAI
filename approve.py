"""Copy new rows from feedback.csv to approved_feedback.csv. Check feedback.csv first."""
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent
FEEDBACK = ROOT / "feedback.csv"
APPROVED = ROOT / "approved_feedback.csv"

if not FEEDBACK.exists():
    sys.exit("No feedback.csv found.")
new = pd.read_csv(FEEDBACK).drop_duplicates("sha256", keep="last")
if APPROVED.exists():
    new = new[~new["sha256"].isin(pd.read_csv(APPROVED)["sha256"])]
new.to_csv(APPROVED, mode="a", index=False, header=not APPROVED.exists())
print(f"Added {len(new)} new rows to approved_feedback.csv")
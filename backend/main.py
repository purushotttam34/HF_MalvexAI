import hashlib
import io
import re
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
import pefile
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

MODELS = Path(__file__).resolve().parent.parent / "models"
model = joblib.load(MODELS / "final_malware_model.pkl")
FEATURES = list(joblib.load(MODELS / "feature_names.pkl"))
# Verified against VirusShare samples: class 0 = malware, 1 = safe
MALWARE_COL = list(model.classes_).index(0)
THRESHOLD = 0.5
MAX_BYTES = 100 * 1024 * 1024
ALIASES = {"numberofsections": "sectionsnb"}  # other names with the same meaning

app = FastAPI(title="MalvexAI")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])


# ---------- Feature extraction ----------

def stats(prefix, values, names):
    mean, low, high = names
    return {prefix + mean: sum(values) / len(values) if values else 0,
            prefix + low: min(values, default=0),
            prefix + high: max(values, default=0)}


def version_count(pe):
    keys = set()
    for group in getattr(pe, "FileInfo", []):
        for info in group:
            if info.Key == b"StringFileInfo":
                for table in info.StringTable:
                    keys.update(table.entries)
            elif info.Key == b"VarFileInfo":
                for var in info.Var:
                    keys.update(var.entry)
    if hasattr(pe, "VS_FIXEDFILEINFO"):
        keys.update(["flags", "os", "type", "file_version",
                     "product_version", "signature", "struct_version"])
    return len(keys)


def resource_info(pe):
    entropies, sizes = [], []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for kind in (root.entries if root else []):
        if not hasattr(kind, "directory"):
            continue
        for item in kind.directory.entries:
            if not hasattr(item, "directory"):
                continue
            for lang in item.directory.entries:
                d = lang.data.struct
                blob = pe.get_data(d.OffsetToData, d.Size)
                entropies.append(pe.sections[0].entropy_H(blob))
                sizes.append(d.Size)
    return entropies, sizes


def extract(pe):
    f = {}
    for name in ("Machine", "SizeOfOptionalHeader", "Characteristics"):
        f[name] = getattr(pe.FILE_HEADER, name)
    for name in FEATURES:
        if hasattr(pe.OPTIONAL_HEADER, name):
            f[name] = getattr(pe.OPTIONAL_HEADER, name)
    f.setdefault("BaseOfData", 0)  # not present in 64-bit files

    sections = pe.sections
    f["SectionsNb"] = len(sections)
    f.update(stats("Sections", [s.get_entropy() for s in sections],
                   ("MeanEntropy", "MinEntropy", "MaxEntropy")))
    f.update(stats("", [s.SizeOfRawData for s in sections],
                   ("SectionsMeanRawsize", "SectionsMinRawsize", "SectionMaxRawsize")))
    f.update(stats("", [s.Misc_VirtualSize for s in sections],
                   ("SectionsMeanVirtualsize", "SectionsMinVirtualsize", "SectionMaxVirtualsize")))

    dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    imports = [i for d in dlls for i in d.imports]
    f["ImportsNbDLL"] = len(dlls)
    f["ImportsNb"] = len(imports)
    f["ImportsNbOrdinal"] = sum(i.name is None for i in imports)
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    f["ExportNb"] = len(exports.symbols) if exports else 0

    entropies, sizes = resource_info(pe)
    f["ResourcesNb"] = len(sizes)
    f.update(stats("Resources", entropies, ("MeanEntropy", "MinEntropy", "MaxEntropy")))
    f.update(stats("Resources", sizes, ("MeanSize", "MinSize", "MaxSize")))

    config = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    f["LoadConfigurationSize"] = config.struct.Size if config else 0
    f["VersionInformationSize"] = version_count(pe)
    return f


# ---------- Prediction and report ----------

def classify(df):
    probs = model.predict_proba(df[FEATURES])[:, MALWARE_COL]
    return [{"verdict": "malware" if p >= THRESHOLD else "safe",
             "malware_probability": round(float(p), 4)} for p in probs]


def top_features(features):
    """The 5 features that moved the score most along the trees' paths."""
    row = pd.DataFrame([features])[FEATURES].to_numpy(dtype="float32")
    total = [0.0] * len(FEATURES)
    for est in model.estimators_:
        tree = est.tree_
        path = est.decision_path(row).indices
        values = tree.value[path, 0, :]
        probs = values[:, MALWARE_COL] / values.sum(axis=1)
        for i in range(len(path) - 1):
            total[tree.feature[path[i]]] += probs[i + 1] - probs[i]
    best = sorted(range(len(FEATURES)), key=lambda i: -abs(total[i]))[:5]
    return [{"feature": FEATURES[i], "value": round(float(row[0][i]), 2),
             "pushed_toward": "malware" if total[i] > 0 else "safe"} for i in best]


def report(pe, data, filename, features):
    return {
        "file_name": filename,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "architecture": {0x14c: "32-bit x86", 0x8664: "64-bit x64"}.get(pe.FILE_HEADER.Machine, "Other"),
        "sections": [{"name": s.Name.rstrip(b"\0").decode(errors="replace"),
                      "entropy": round(s.get_entropy(), 2)} for s in pe.sections],
        "imported_dlls": [d.dll.decode(errors="replace")
                          for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])],
        "top_features": top_features(features),
    }


# ---------- Uploads ----------

def read_upload(file):
    data = file.file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise HTTPException(400, "File is empty or over 100 MB")
    return data


def normalise(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def convert(df):
    """Rename differently written columns and reject incompatible datasets."""
    known = {normalise(f): f for f in FEATURES}
    df = df.rename(columns=lambda c: known.get(ALIASES.get(normalise(c), normalise(c)), c))
    if df.columns.duplicated().any():
        raise HTTPException(400, "Two columns match the same feature")
    missing = [f for f in FEATURES if f not in df.columns]
    if missing:
        raise HTTPException(400, f"Incompatible dataset: {len(missing)} of {len(FEATURES)} "
                                 f"features missing, e.g. {', '.join(missing[:5])}")
    return df


# ---------- Routes ----------

@app.get("/")
def health():
    return {"status": "ok"}


@app.post("/predict")
def predict(file: UploadFile = File(...)):
    data = read_upload(file)
    try:
        header = data.split(b"\n", 1)[0]
        sep = max(["|", ",", ";", "\t"], key=lambda s: header.count(s.encode()))
        df = pd.read_csv(io.BytesIO(data), sep=sep, low_memory=False)
    except Exception:
        raise HTTPException(400, "Could not read the CSV")
    df = convert(df)
    try:
        results = classify(df)
    except ValueError:
        raise HTTPException(400, "CSV has no rows or has invalid values")
    return {"total": len(results),
            "malware_count": sum(r["verdict"] == "malware" for r in results),
            "results": results[:1000]}


@app.post("/scan")
def scan(file: UploadFile = File(...)):
    if not (file.filename or "").lower().endswith((".exe", ".dll")):
        raise HTTPException(400, "Upload an .exe or .dll file")
    data = read_upload(file)
    try:
        # Parsed from memory; the file is never saved or run
        pe = pefile.PE(data=data)
        features = extract(pe)
        result = classify(pd.DataFrame([features]))[0]
    except Exception:
        raise HTTPException(400, "Not a valid or readable PE file")
    return {"filename": file.filename, **result,
            "report": report(pe, data, file.filename, features)}


FEEDBACK = MODELS.parent / "feedback.csv"
APPROVED = MODELS.parent / "approved_feedback.csv"
DATASET = MODELS.parent / "dataset" / "validated_dataset.csv"
# Fingerprints of the files already in the training dataset
KNOWN_MD5 = set(pd.read_csv(DATASET, usecols=["md5"])["md5"]) if DATASET.exists() else set()


def already_saved(sha256):
    return any(path.exists() and sha256 in set(pd.read_csv(path, usecols=["sha256"])["sha256"])
               for path in (FEEDBACK, APPROVED))


@app.post("/feedback")
def feedback(file: UploadFile = File(...), label: int = Form(...)):
    if label not in (0, 1):  # 0 = malware, 1 = legitimate
        raise HTTPException(400, "Label must be 0 or 1")
    data = read_upload(file)
    sha256 = hashlib.sha256(data).hexdigest()
    if hashlib.md5(data).hexdigest() in KNOWN_MD5:
        return {"status": "known"}
    if already_saved(sha256):
        return {"status": "duplicate"}
    try:
        features = extract(pefile.PE(data=data))
    except Exception:
        raise HTTPException(400, "Not a valid or readable PE file")
    row = {"sha256": sha256, "legitimate": label,
           **{name: features[name] for name in FEATURES}}
    pd.DataFrame([row]).to_csv(FEEDBACK, mode="a", index=False,
                               header=not FEEDBACK.exists())
    return {"status": "saved"}
import hashlib
import re
from datetime import datetime, timezone
import io
from pathlib import Path

import joblib
import pandas as pd
import pefile
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

MODELS = Path(__file__).resolve().parent.parent / "models"
model = joblib.load(MODELS / "final_malware_model.pkl")
FEATURES = list(joblib.load(MODELS / "feature_names.pkl"))
MALWARE_COL = list(model.classes_).index(0)
MAX_BYTES = 100 * 1024 * 1024

app = FastAPI(title="MalvexAI")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])


def classify(df):
    probs = model.predict_proba(df[FEATURES])[:, MALWARE_COL]
    return [{"verdict": "malware" if p >= 0.5 else "safe",
             "malware_probability": round(float(p), 4)} for p in probs]


def read_upload(file):
    data = file.file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise HTTPException(400, "File is empty or over 100 MB")
    return data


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


def extract(pe):
    f = {}
    for name in ("Machine", "SizeOfOptionalHeader", "Characteristics"):
        f[name] = getattr(pe.FILE_HEADER, name)
    for name in FEATURES:
        if hasattr(pe.OPTIONAL_HEADER, name):
            f[name] = getattr(pe.OPTIONAL_HEADER, name)
    f.setdefault("BaseOfData", 0)

    s = pe.sections
    f["SectionsNb"] = len(s)
    f.update(stats("Sections", [x.get_entropy() for x in s],
                   ("MeanEntropy", "MinEntropy", "MaxEntropy")))
    raw = [x.SizeOfRawData for x in s]
    virt = [x.Misc_VirtualSize for x in s]
    f.update(stats("", raw, ("SectionsMeanRawsize", "SectionsMinRawsize", "SectionMaxRawsize")))
    f.update(stats("", virt, ("SectionsMeanVirtualsize", "SectionsMinVirtualsize", "SectionMaxVirtualsize")))

    dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    imports = [i for d in dlls for i in d.imports]
    f["ImportsNbDLL"] = len(dlls)
    f["ImportsNb"] = len(imports)
    f["ImportsNbOrdinal"] = sum(i.name is None for i in imports)
    exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    f["ExportNb"] = len(exports.symbols) if exports else 0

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
    f["ResourcesNb"] = len(sizes)
    f.update(stats("Resources", entropies, ("MeanEntropy", "MinEntropy", "MaxEntropy")))
    f.update(stats("Resources", sizes, ("MeanSize", "MinSize", "MaxSize")))

    config = getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None)
    f["LoadConfigurationSize"] = config.struct.Size if config else 0
    f["VersionInformationSize"] = version_count(pe)
    return f

def report(pe, data, filename):
    return {
        "file_name": filename,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "architecture": {0x14c: "32-bit x86", 0x8664: "64-bit x64"}.get(pe.FILE_HEADER.Machine, "Other"),
        "sections": [{"name": s.Name.rstrip(b"\0").decode(errors="replace"),
                      "entropy": round(s.get_entropy(), 2)} for s in pe.sections],
        "imported_dlls": [d.dll.decode(errors="replace")
                          for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])],
    }

def top_features(features):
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

ALIASES = {"numberofsections": "sectionsnb"}  # add other names with the same meaning

def key(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())

def convert(df):
    known = {key(f): f for f in FEATURES}
    df = df.rename(columns=lambda c: known.get(ALIASES.get(key(c), key(c)), c))
    if df.columns.duplicated().any():
        raise HTTPException(400, "Two columns match the same feature")
    missing = [f for f in FEATURES if f not in df.columns]
    if missing:
        raise HTTPException(400, f"Incompatible dataset: {len(missing)} of {len(FEATURES)} features missing, e.g. {', '.join(missing[:5])}")
    return df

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
        result = classify(pd.DataFrame([extract(pe)]))[0]
        details = report(pe, data, file.filename)
    except Exception:
        raise HTTPException(400, "Not a valid or readable PE file")
    details["top_features"] = top_features(extract(pe))
    return {"filename": file.filename, **result, "report": details}
## Backend

Checks whether a Windows file looks like malware. No AI APIs are used.

### How to run it

You need Python 3.12.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --app-dir backend
```

Then open http://127.0.0.1:8000/docs

### What it does

- **/scan**: upload an .exe or .dll. The file is read, never run.
- **/predict**: upload a CSV of file features.

### Good to know

The model scored 99.5% in testing on our dataset. Scanning real files is still experimental, so don't rely on it as your only protection.
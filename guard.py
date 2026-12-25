import subprocess, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))
from main import classify, extract, pd, pefile, MAX_BYTES

def alert(message):
    if sys.platform == "win32":
        import ctypes, os, threading
        os.system("")  # turns on terminal colours
        threading.Thread(target=ctypes.windll.user32.MessageBoxW,
                         args=(0, message, "MalvexAI MALWARE ALERT", 0x1010)).start()
    print(f"\033[97;41m MALWARE ALERT \033[0m {message}\a", flush=True)
    if sys.platform == "darwin":
        script = 'on run argv\ndisplay notification (item 1 of argv) with title "MalvexAI" sound name "Basso"\nend run'
        subprocess.run(["osascript", "-e", script, message])
        
def scan(path):
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("over 100 MB")
        pe = pefile.PE(data=path.read_bytes())
        result = classify(pd.DataFrame([extract(pe)]))[0]
        if result["verdict"] == "malware":
                       alert(f"{path.name} looks like malware. Do not open it. Please block or delete it.")
        else:
            print(f"No malware detected: {path.name}", flush=True)
    except Exception as error:
        print(f"Could not check {path.name}: {error}", flush=True)

def watch(folder):
    folder.mkdir(parents=True, exist_ok=True)
    print(f"Watching {folder} (Ctrl+C to stop)", flush=True)
    last, done = {}, {}
    while True:
        for path in folder.rglob("*"):
            if ".venv" in path.parts:
                continue
            try:
                if path.suffix.lower() not in (".exe", ".dll") or not path.is_file():
                    continue
                info = path.stat()
            except OSError:
                continue  # file was moved, deleted or is not readable
            state = (info.st_size, info.st_mtime)
            # Scan only after the file has stopped changing, and only once
            if last.get(path) == state and done.get(path) != state:
                scan(path)
                done[path] = state
            last[path] = state
        time.sleep(2)

if "--test" in sys.argv:
    alert("SIMULATED test alert, no real malware")
else:
    try:
        watch(Path(sys.argv[1] if len(sys.argv) > 1 else "watch").expanduser())
    except KeyboardInterrupt:
        print("Stopped")
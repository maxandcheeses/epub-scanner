"""The permanent record of everything the scanner changed: /logs/changes.log, one line per change. Kept when the container is replaced."""
import os, time
from common import shown
FILE = os.path.join(os.environ.get("LOGS", "/logs"), "changes.log")

def record(what, file, **details):
    """Written before anything else happens, and an error here stops the change: no change without a record."""
    if os.path.exists(FILE) and os.path.getsize(FILE) > 20 << 20: os.replace(FILE, f"{FILE}.{time.strftime('%Y%m%d-%H%M%S')}")      # a new file every 20 MB; old ones are kept
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {what:<16}  {shown(file)}" + "".join(f"  | {k}: {shown(str(v))}" for k, v in details.items() if v)
    with open(FILE, "a") as f: f.write(line + "\n"); f.flush(); os.fsync(f.fileno())

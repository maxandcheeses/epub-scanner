"""Shared by the watcher and the scanner command."""
import hashlib, json, os

VERSION = os.environ.get("VERSION", "dev")          # date.build number, set by CI

BAD, DOUBT, ADVERT, DAMAGED, NOTE = "malware", "doubtful", "advert", "damaged", "note"          # a note is only mentioned in the log
IGNORED, TRUSTED = "ignored", "trusted"          # by an exception in rules.toml
STATE, QUARANTINE = os.environ.get("STATE", "/state"), os.environ.get("QUARANTINE", "/quarantine")

def shown(text):
    """File names come from strangers: no line breaks or terminal codes in what is printed."""
    return "".join(c if c.isprintable() else "?" for c in text)

def sha(path):
    with open(path, "rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()

def load(path, default):
    try:
        with open(path) as f: return json.load(f)
    except FileNotFoundError: return default

def save(path, data):
    with open(path + ".new", "w") as f: json.dump(data, f)
    os.replace(path + ".new", path)

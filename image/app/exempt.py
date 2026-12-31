"""The [[exceptions]] in rules.toml: files and folders to leave alone."""
import fnmatch, re
from item import ext

METHODS = ("file", "folder", "pattern", "regex", "extension", "sha256")
DETECTORS = {"fingerprint", "header", "extension", "size", "strings", "links", "structure"}

class Exemption:
    def __init__(self, x):
        used = [m for m in METHODS if m in x]
        if len(used) != 1 or not str(x[used[0]]).strip(): raise ValueError(f"an exception needs exactly one of: {', '.join(METHODS)}")
        if unknown := set(x) - {*METHODS, "action", "detectors"}: raise ValueError(f"unknown word in an exception: {', '.join(sorted(unknown))}")
        self.method, value, self.action, self.detectors = used[0], str(x[used[0]]), x.get("action"), set(x.get("detectors", []))
        if self.action not in ("ignore", "trust", "skip"): raise ValueError("an exception's action must be ignore, trust or skip")
        if (self.action == "skip") != bool(self.detectors) or self.detectors - DETECTORS: raise ValueError(f"action skip needs detectors, from: {', '.join(sorted(DETECTORS))}")
        if self.method in ("file", "folder"): value = value.strip("/")
        if self.method == "extension": value = value.lower().lstrip(".")
        if self.method == "sha256":
            value = value.lower()
            if not re.fullmatch("[0-9a-f]{64}", value): raise ValueError("a sha256 has 64 characters, 0-9 and a-f")
        if not value or (self.method == "pattern" and not value.strip("*?/")): raise ValueError("an exception for everything isn't allowed")
        self.value = re.compile(value) if self.method == "regex" else re.compile(fnmatch.translate(value)) if self.method == "pattern" else value
    def matches(self, path, digest):
        m, v = self.method, self.value
        if m == "file": return path == v
        if m == "folder": return path.startswith(v + "/")
        if m == "pattern": return bool(v.match(path))
        if m == "regex": return bool(v.search(path))
        if m == "extension": return ext(path) == v
        return digest == v

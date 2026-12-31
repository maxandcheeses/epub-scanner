"""Reads rules.toml. The person's own copy is /config/rules.toml; it starts as a copy of the built-in one."""
import hashlib, os, re, shutil, tomllib
import adverts
from exempt import Exemption

BUILT_IN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.toml")
FILE = os.path.join(os.environ.get("CONFIG", "/config"), "rules.toml")
ENGINE = 5          # raise after changing the detectors: everything is checked again

def words(found, backwards=False):
    found = [w.encode() for w in found if w]
    if backwards: found += [w[::-1] for w in found]
    return re.compile(b"|".join(map(re.escape, found)), re.I) if found else re.compile(rb"(?!)")

class Rules:
    def __init__(self, path):
        with open(path, "rb") as f: text = f.read()
        r = tomllib.loads(text.decode())
        self.version = f"{ENGINE}-{hashlib.sha256(text).hexdigest()[:16]}"
        s, e, w = r["size"], r["extensions"], r["strings"]
        self.epub_min, self.epub_max, self.unpacked_max, self.files_max = int(s["epub_min_kb"] * 1024), int(s["epub_max_mb"] * 1024**2), int(s["unpacked_max_gb"] * 1024**3), int(s["files_max"])
        low = lambda names: {n.lower().lstrip(".") for n in names}
        self.ext_malware, self.ext_suspicious, self.ext_ignore = low(e["malware"]), low(e["suspicious"]), {n.lower() for n in e["ignore"]}
        self.headers = [(bytes.fromhex(h), name) for h, name in r["headers"]["malware"]]
        if any(len(h) < 2 for h, _ in self.headers): raise ValueError("a header needs at least 2 bytes")
        self.s_malware, self.s_code, self.s_pages = words(w["malware"]), words(w["code"], True), words(w["pages"])
        k = r.get("links") or tomllib.loads(open(BUILT_IN, encoding="utf8").read())["links"]      # not in rules files from before 2027
        self.link_files, self.link_short = low(k["files"]), low(k["shorteners"])
        self.adverts = [adverts.Rule(a) for a in r.get("adverts", [])]
        self.exceptions = [Exemption(x) for x in r.get("exceptions", [])]
        self.fingerprints = {f.lower() for f in r["fingerprints"]["malware"]}

    def exception(self, path, digest=""):
        """(ignore or trust or None, detectors to skip). Without a digest, exceptions by sha256 can't match yet."""
        skip = set()
        for x in self.exceptions:
            if x.matches(path, digest):
                if x.action != "skip": return x.action, skip
                skip |= x.detectors
        return None, skip

def load():
    if not os.path.exists(FILE): shutil.copyfile(BUILT_IN, FILE)
    return Rules(FILE)

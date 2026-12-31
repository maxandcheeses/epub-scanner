"""Reads rules.toml. The person's own copy is /config/rules.toml; it starts as a copy of the built-in one."""
import hashlib, json, os, re, shutil, tomllib
import adverts
from common import ADVERT, BAD, DAMAGED, DOUBT, NOTE
from exempt import Exemption

BUILT_IN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.toml")
FILE = os.path.join(os.environ.get("CONFIG", "/config"), "rules.toml")
ENGINE = 6          # raise after changing the detectors: everything is checked again

ACTIONS = {"quarantine": BAD, "hold": DOUBT, "log": NOTE, "off": None}

def words(found, backwards=False):
    found = [w.encode() for w in found if w]
    if backwards: found += [w[::-1] for w in found]
    return re.compile(b"|".join(map(re.escape, found)), re.I) if found else re.compile(rb"(?!)")

class Rules:
    def __init__(self, path):
        with open(path, "rb") as f: text = f.read()
        r = tomllib.loads(text.decode())
        self.version = f"{ENGINE}-{hashlib.sha256(text).hexdigest()[:16]}"
        checks = json.dumps({k: v for k, v in r.items() if k != "history"}, sort_keys=True, default=str)      # comments and [history] don't change what a check finds
        self.checks = f"{ENGINE}-{hashlib.sha256(checks.encode()).hexdigest()[:16]}"
        s, e, w = r["size"], r["extensions"], r["strings"]
        self.epub_min, self.epub_max, self.unpacked_max, self.files_max = int(s["epub_min_kb"] * 1024), int(s["epub_max_mb"] * 1024**2), int(s["unpacked_max_gb"] * 1024**3), int(s["files_max"])
        low = lambda names: {n.lower().lstrip(".") for n in names}
        self.ext_malware, self.ext_suspicious, self.ext_ignore = low(e["malware"]), low(e["suspicious"]), {n.lower() for n in e["ignore"]}
        self.headers = [(bytes.fromhex(h), name) for h, name in r["headers"]["malware"]]
        if any(len(h) < 2 for h, _ in self.headers): raise ValueError("a header needs at least 2 bytes")
        self.s_malware, self.s_code, self.s_pages = words(w["malware"]), words(w["code"], True), words(w["pages"])
        with open(BUILT_IN, "rb") as f: built_in = tomllib.load(f)                    # for what an older rules file doesn't have yet
        k, mine = r.get("links") or built_in["links"], r.get("actions", {})
        if unknown := set(mine) - set(built_in["actions"]): raise ValueError(f"unknown check in [actions]: {', '.join(sorted(unknown))}")
        if wrong := [f"{c} = {a!r}" for c, a in mine.items() if a not in ACTIONS]: raise ValueError(f"[actions] can be {', '.join(ACTIONS)}, not: {'; '.join(wrong)}")
        days = r.get("history", {}).get("forget_after_days", built_in["history"]["forget_after_days"])
        if days != "never" and (isinstance(days, bool) or not isinstance(days, (int, float)) or not days >= 0): raise ValueError(f"[history] forget_after_days must be a number of days or \"never\", not {days!r}")
        self.forget_days = None if days == "never" else days
        self.actions = {c: ACTIONS[a] for c, a in {**built_in["actions"], **mine}.items()}
        self.link_files, self.link_short = low(k["files"]), low(k["shorteners"])
        self.adverts = [adverts.Rule(a) for a in r.get("adverts", [])]
        self.exceptions = [Exemption(x) for x in r.get("exceptions", [])]
        self.fingerprints = {f.lower() for f in r["fingerprints"]["malware"]}

    def act(self, found):
        """Turns the check in each finding into what is to be done about it. Adverts have their own rules, and damaged books are never passed on."""
        out = [(k if k in (ADVERT, DAMAGED) else self.actions[k], why) for k, why in found]
        return [(k, why) for k, why in out if k]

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

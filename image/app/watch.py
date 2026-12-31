"""Sleeps until something changes in /input. EPUBs that pass every check are copied to /output, once each. Malware is moved to /quarantine.
EPUBs it can't vouch for stay where they are, until 'scanner release ID'. Nothing is ever run or unpacked to disk."""
import os, shutil, signal, sys, time
from multiprocessing import Pool
import adverts
import history
from changelog import record
import rules as rulebook
from engine import check
from item import ext
from folderwatch import FolderWatch
from common import ADVERT, BAD, IGNORED, NOTE, QUARANTINE, STATE, TRUSTED, load, save, sha, shown

IN, OUT, EVERY = os.environ.get("INPUT", "/input"), os.environ.get("OUTPUT", "/output"), int(os.environ.get("EVERY", 30))
MODE = os.environ.get("WATCH", "both")                       # inotify: woken by changes; polling: looks every POLL_EVERY seconds; both
if MODE not in ("inotify", "polling", "both"): sys.exit(f"WATCH must be inotify, polling or both, not {MODE}")
POLL_EVERY = int(os.environ.get("POLL_EVERY") or (60 if MODE == "polling" else 3600))
FILES, DELIVERED, ALLOWED, INDEX, GONE, ASKED = f"{STATE}/files.json", f"{STATE}/delivered.json", f"{STATE}/allowed.json", f"{QUARANTINE}/index.json", f"{STATE}/gone.json", f"{STATE}/release"
RULES = None         # the current rules, also in the worker processes

def log(m): print(shown(m), flush=True)
def alive(): open("/tmp/alive", "w").close()
def fail(e): raise e

def torrents(watch):
    """Watches every folder and returns {top-level name: {file: [size, mtime]}}, without hidden files and unfinished downloads,
    and whether there were folders it wasn't watching yet"""
    found, new = {}, False
    for d, dirs, names in os.walk(IN, onerror=fail):
        dirs[:] = [x for x in dirs if not x.startswith(".")]
        new = watch.add(d) or new
        for n in names:
            if n.startswith(".") or n.lower().endswith((".!qb", ".part")): continue
            p = os.path.join(d, n); st = os.lstat(p); rel = os.path.relpath(p, IN)
            found.setdefault(rel.split(os.sep)[0], {})[rel] = [st.st_size, st.st_mtime_ns]
    return found, new

def worker(rules):
    global RULES
    RULES = rules; signal.signal(signal.SIGTERM, signal.SIG_DFL)

def examine(rel):
    p = os.path.join(IN, rel)
    try: digest = sha(p) if not os.path.islink(p) else ""          # before the check: only this content may be passed on
    except OSError: digest = ""
    return rel, digest, check(p, RULES, digest, rel)

class Scanner:
    def __init__(self):
        old = load(FILES, {})
        self.files = old.get("files", {}) if old.get("rules") == RULES.checks else {}      # file: [[size, mtime], findings, sha256]
        self.delivered, self.allowed, self.index = set(load(DELIVERED, [])), set(load(ALLOWED, [])), load(INDEX, [])
        self.gone = load(GONE, {})            # passed on, but the download is missing: since when
        self.stuck = set()                   # malware that can't be removed: not tried again until a restart
        self.last, self.watch, self.busy = {}, FolderWatch(MODE != "polling"), True
        self.watch.add(ASKED); self.watch.add(os.path.dirname(rulebook.FILE))

    def quarantine(self, rel, digest, why):
        src, dst = os.path.join(IN, rel), f"{QUARANTINE}/{digest[:8]}.quarantined"
        if not os.path.exists(dst):
            shutil.copyfile(src, dst + ".new", follow_symlinks=False)
            if sha(dst + ".new") != digest: os.remove(dst + ".new"); raise OSError(f"changed during the check: {rel}")
            os.chmod(dst + ".new", 0o400); os.rename(dst + ".new", dst)
        new = not any(e["id"] == digest[:8] and e["file"] == rel for e in self.index)      # not new: it couldn't be removed before
        if new: self.index.append({"id": digest[:8], "file": rel, "sha256": digest, "why": why, "when": time.strftime("%Y-%m-%d %H:%M")})
        save(INDEX, self.index)                                    # recorded before the original goes
        if new: record("QUARANTINED", rel, id=digest[:8], sha256=digest, why="; ".join(why[:5]))
        try: os.remove(src)
        except PermissionError:
            if rel not in self.stuck: log(f"MALWARE, copied to quarantine as {digest[:8]}, BUT IT CAN'T BE REMOVED (no permission), delete it yourself: {rel} ({'; '.join(why[:3])})")
            if new: record("NOT REMOVED", rel, why="no permission; a copy is in quarantine, the original is still there")
            self.stuck.add(rel); return False
        log(f"MALWARE, quarantined as {digest[:8]}: {rel} ({'; '.join(why[:3])})")
        return True

    def deliver(self, rel, digest):
        """False if a book with this name is still waiting to be imported"""
        dst = os.path.join(OUT, os.path.basename(rel)); part = dst + ".part"      # Calibre-Web ignores .part
        if os.path.lexists(dst): return False
        try:
            shutil.copyfile(os.path.join(IN, rel), part, follow_symlinks=False)
            if not digest or sha(part) != digest: raise OSError(f"changed since the check: {rel}")
            note, removed = self.without_adverts(rel, part)
            for page, text, times in adverts.summary(removed): record("ADVERT REMOVED", rel, page=page, text=text, times=times if times > 1 else "")
            record("PASSED ON", rel, to=os.path.basename(dst), sha256=sha(part) if removed else digest, note=note.strip(", "))
            os.chmod(part, 0o666); os.rename(part, dst)
        except OSError:
            for p in (part, part + ".clean.part"):
                if os.path.lexists(p): os.remove(p)
            self.files.pop(rel, None); raise
        self.delivered.add(rel); save(DELIVERED, sorted(self.delivered)); log(f"passed{note}: {rel}")
        return True

    def without_adverts(self, rel, part):
        """Replaces the copy by one without adverts, if there are any. If that doesn't work out the book passes as it is: adverts aren't dangerous."""
        if not any(k == ADVERT for k, _ in self.files[rel][1]): return "", []      # a trusted book has no findings, so it stays as it is
        new = part + ".clean.part"
        try:
            removed, left = adverts.clean(part, new, RULES.adverts)
            if removed and any(k not in (ADVERT, NOTE, "doubtful") for k, _ in check(new, RULES)): raise ValueError("the copy without adverts isn't right")
            if removed: os.replace(new, part)
        except OSError: raise
        except Exception as e: removed, left = [], f"some ({e})"
        if os.path.lexists(new): os.remove(new)
        return (f", {len(removed)} advert(s) removed" if removed else "") + (f", {left} advert(s) left in" if left else ""), removed

    def handle(self, rel):
        sig, found, digest = self.files[rel]
        if digest in self.allowed: found = []
        if any(k == BAD for k, _ in found):
            if rel not in self.stuck and self.quarantine(rel, digest or sha(os.path.join(IN, rel)), [w for k, w in found if k == BAD]): del self.files[rel]
        elif ext(rel) == "epub" and rel not in self.delivered and all(k in (ADVERT, NOTE, TRUSTED) for k, _ in found): return self.deliver(rel, digest)

    def release(self):
        for name in os.listdir(ASKED):
            if name.startswith("forget-"):
                wanted = load(f"{ASKED}/{name}", ""); os.remove(f"{ASKED}/{name}")
                self.forget(history.matching(self.delivered, wanted), "asked by hand"); continue
            os.remove(f"{ASKED}/{name}")
            back = [e for e in self.index if e["id"] == name]
            digests = {e["sha256"] for e in back} | {d for _, _, d in self.files.values() if d and d[:8] == name}
            self.allowed |= digests; save(ALLOWED, sorted(self.allowed))
            for e in back:
                dst = os.path.join(IN, e["file"])
                if os.path.lexists(dst): log(f"not put back, there is a file already: {e['file']}"); continue
                record("PUT BACK", e["file"], id=name, why="released by hand")
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copyfile(f"{QUARANTINE}/{name}.quarantined", dst + ".part"); os.chmod(dst + ".part", 0o666); os.rename(dst + ".part", dst)
                self.index.remove(e); save(INDEX, self.index)
            if back and not any(e["id"] == name for e in self.index): os.remove(f"{QUARANTINE}/{name}.quarantined")
            if digests: record("RELEASED", name, sha256=", ".join(sorted(digests)), files="; ".join(f for f, (_, _, d) in self.files.items() if d in digests))
            log(f"released: {name}" if digests else f"nothing here is called {name}")

    def forget(self, books, why):
        """These books may be passed on again"""
        if not books: return
        for name, n in history.grouped(books): record("FORGOTTEN", name, books=n, why=why); log(f"forgotten ({why}): {name}" + (f", {n} books" if n > 1 else ""))
        self.delivered -= set(books); save(DELIVERED, sorted(self.delivered))
        for f in books: self.gone.pop(f, None)

    def look(self, pool):
        """One round. Afterwards self.busy tells if another is needed: files still being written, or books waiting to be passed on."""
        self.watch.clear(); self.busy = True
        new_rules(); self.release()
        now, new_folders = torrents(self.watch)
        busy = new_folders or now != self.last
        everything = {f for t in now.values() for f in t}
        before = dict(self.gone)
        self.forget(history.overdue(self.delivered, self.gone, everything, time.time(), RULES.forget_days), "the download was removed")
        if self.gone != before: save(GONE, self.gone)
        gone = [f for f in self.files if f not in everything]
        for f in gone: del self.files[f]
        settled = {f: sig for t, fs in now.items() if self.last.get(t) == fs for f, sig in fs.items() if RULES.exception(f)[0] != "ignore"}      # unchanged since the last look
        todo = [f for f, sig in settled.items() if f not in self.files or self.files[f][0] != sig]
        if len(todo) > 50: log(f"checking {len(todo)} files")
        for n, (rel, digest, found) in enumerate(pool.imap_unordered(examine, todo, 4), 1):
            self.files[rel] = [settled[rel], found, digest]
            held = [w for k, w in found if k not in (BAD, ADVERT, NOTE, IGNORED, TRUSTED)]
            if held and ext(rel) == "epub" and rel not in self.delivered and digest not in self.allowed and not any(k == BAD for k, _ in found):
                log(f"HELD BACK, {digest[:8]}: {rel} ({'; '.join(held[:3])})")
            ads = [w for k, w in found if k == ADVERT]
            if ads: log(f"advert in {rel}: {ads[0]}" + (f" and {len(ads) - 1} more" if len(ads) > 1 else ""))
            for w in [w for k, w in found if k == NOTE]: log(f"note about {rel}: {w}")
            alive()
            if n % 500 == 0: log(f"  {n} of {len(todo)}"); save(FILES, {"rules": RULES.checks, "files": self.files})
        for rel in sorted(settled):
            if rel in self.files:
                try: busy = self.handle(rel) is False or busy
                except OSError as e: log(f"trying again: {e}"); busy = True
                alive()
        if todo or gone: save(FILES, {"rules": RULES.checks, "files": self.files})
        self.last, self.busy = now, busy

def new_rules():
    """Starts over with the new rules if rules.toml was changed. A mistake in it doesn't stop the scanner: it keeps the old rules."""
    global COMPLAINED
    try: changed = rulebook.load().version != RULES.version
    except Exception as e:
        if str(e) != COMPLAINED: COMPLAINED = str(e); log(f"MISTAKE IN rules.toml, still using the old rules: {e!r}")
        return
    COMPLAINED = ""
    if changed: raise Restart

COMPLAINED = ""
class Restart(Exception): pass

def main():
    global RULES
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    os.umask(0o077); os.makedirs(ASKED, exist_ok=True)
    RULES = rulebook.load(); s = Scanner(); log(f"watching {IN}: {len(s.files)} files known, {len(s.delivered)} already passed on; mode: {MODE}")
    idle = False
    with Pool(int(os.environ.get("WORKERS", 3)), worker, (RULES,)) as pool:
        while True:
            alive()
            try: s.look(pool)
            except Restart: log("rules.toml was changed"); record("RULES CHANGED", "rules.toml", version=rulebook.load().version); break
            except OSError as e: log(f"trying again: {e}")
            if s.busy: idle = False; time.sleep(EVERY); continue
            if not idle: log("idle until something arrives"); idle = True
            look_at = time.monotonic() + POLL_EVERY if MODE != "inotify" or not s.watch.works else float("inf")
            while (left := look_at - time.monotonic()) > 0:          # asleep: touches only memory, no disks
                alive()
                if s.watch.works:
                    if s.watch.wait(min(60, left)): break
                else: time.sleep(min(60, left))
            time.sleep(1)

    os.execv(sys.executable, [sys.executable, os.path.abspath(__file__)])

if __name__ == "__main__": main()

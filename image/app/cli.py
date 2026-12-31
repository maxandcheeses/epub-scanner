"""scanner list          what is in quarantine and what is held back
scanner log [N]       the last N changes it made (20)
scanner check PATH    only report on a file or folder; changes nothing
scanner clean IN OUT  write a copy of an EPUB without adverts
scanner forget PATH   pass a book, or all books in a folder, on again: a path in the input folder, or a file name
scanner version       which version this is
scanner release ID    let it through: puts it back if it was quarantined, and passes it on if it's an EPUB"""
import collections, json, os, re, sys, time
from multiprocessing import Pool
import adverts
import changelog
import history
import rules as rulebook
from engine import check
from item import ext
from common import ADVERT, BAD, IGNORED, NOTE, QUARANTINE, STATE, TRUSTED, VERSION, load, sha, shown

def current(): return rulebook.load() if os.path.isdir(os.path.dirname(rulebook.FILE)) else rulebook.Rules(rulebook.BUILT_IN)
def one(p): return p, check(p, RULES, sha(p) if os.path.isfile(p) and not os.path.islink(p) else "", os.path.relpath(p, ROOT))

a = sys.argv[1:]
if a == ["list"]:
    index, files = load(f"{QUARANTINE}/index.json", []), load(f"{STATE}/files.json", {}).get("files", {})
    done, allowed = set(load(f"{STATE}/delivered.json", [])), set(load(f"{STATE}/allowed.json", []))
    held = [(d, f, found) for f, (_, found, d) in sorted(files.items()) if ext(f) == "epub" and f not in done and d not in allowed and any(k not in (ADVERT, NOTE, IGNORED, TRUSTED) for k, _ in found) and not any(k == BAD for k, _ in found)]
    print(f"IN QUARANTINE: {len(index)}")
    for e in index: print(f"  {e['id']}  {e['when']}  {shown(e['file'])}\n            {shown('; '.join(e['why'])[:300])}")
    other = [(d, f, found) for f, (_, found, d) in sorted(files.items()) if ext(f) != "epub" and d not in allowed and any(k == "doubtful" for k, _ in found)]
    print(f"HELD BACK: {len(held)}")
    for d, f, found in held: print(f"  {d[:8]}  {shown(f)}\n            {shown('; '.join(w for k, w in found if k not in (ADVERT, NOTE))[:300])}")
    print(f"SUSPICIOUS, BUT NOT AN EPUB (never passed on): {len(other)}")
    for d, f, found in other: print(f"  {d[:8]}  {shown(f)}\n            {shown('; '.join(w for k, w in found if k == 'doubtful')[:300])}")
elif a == ["version"]: print(VERSION)
elif a[:1] == ["log"] and len(a) < 3 and (len(a) == 1 or a[1].isdigit()):
    n = int(a[1]) if len(a) > 1 else 20
    if os.path.exists(changelog.FILE):
        with open(changelog.FILE) as f: print("".join(collections.deque(f, n)), end="")
elif len(a) == 2 and a[0] == "check" and os.path.exists(a[1]):
    RULES = current()
    ROOT = "/input" if os.path.abspath(a[1]).startswith("/input") else a[1] if os.path.isdir(a[1]) else os.path.dirname(os.path.abspath(a[1]))
    paths = [a[1]] if os.path.isfile(a[1]) else [os.path.join(d, n) for d, _, ns in os.walk(a[1]) for n in ns]
    count = collections.Counter()
    with Pool(int(os.environ.get("WORKERS", 3))) as pool:
        for p, found in pool.imap_unordered(one, paths, 4):
            kinds = {k for k, _ in found}; count[next((k for k in (BAD, "doubtful", "damaged", ADVERT, IGNORED, TRUSTED) if k in kinds), "clean")] += 1
            for k in sorted(kinds): print(f"{k.upper()}  {shown(os.path.relpath(p, a[1]) if p != a[1] else p)}\n      {shown('; '.join(w for x, w in found if x == k)[:300])}", flush=True)
    print(f"{len(paths)} files: " + ", ".join(f"{n} {k}" for k, n in count.most_common()))
elif len(a) == 3 and a[0] == "clean" and os.path.isfile(a[1]) and not os.path.lexists(a[2]):
    removed, left = adverts.clean(a[1], a[2], current().adverts)
    for page, text, times in adverts.summary(removed): print(f"  {times}x {shown(page)}: {shown(text)}")
    print(f"{len(removed)} advert(s) removed, {left} left in")
elif len(a) == 2 and a[0] == "release" and re.fullmatch("[0-9a-f]{8}", a[1]):
    open(f"{STATE}/release/{a[1]}", "w").close(); print("Will be let through within a minute; see the log.")
elif len(a) == 2 and a[0] == "forget":
    books = history.matching(set(load(f"{STATE}/delivered.json", [])), a[1])
    if not books: sys.exit("No book with this path or file name was passed on. (Everything at once isn't possible.)")
    for f in books[:20]: print("  " + shown(f))
    if len(books) > 20: print(f"  and {len(books) - 20} more")
    new = f"{STATE}/forget.new"
    with open(new, "w") as f: json.dump(a[1], f)
    os.rename(new, f"{STATE}/release/forget-{time.time_ns()}")
    print(f"{len(books)} forgotten within a minute. Those still in the input folder are checked and passed on again.")
else: sys.exit(__doc__)

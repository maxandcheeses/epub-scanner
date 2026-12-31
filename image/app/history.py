"""Which books were passed on, and when to forget them, so that they can be passed on again."""
import os

def overdue(delivered, gone, present, now, days):
    """Updates gone ({book: when its download was first missing}) and returns the books that have been gone for long enough.
    days is None if books are never forgotten. An empty input folder says nothing: its disk may be missing."""
    if days is None: gone.clear(); return []
    if not present: return []
    old = [f for f, since in gone.items() if f in delivered and now - since >= days * 86400]      # also if it is back by now
    for f in list(gone):
        if f in present or f in old or f not in delivered: del gone[f]
    for f in delivered - present - set(old):
        gone.setdefault(f, now)
    if days == 0: old += list(gone); gone.clear()
    return sorted(old)

def matching(delivered, wanted):
    """The books at this path (a file or a folder in the input), or else with this file name"""
    path = os.path.normpath(wanted.removeprefix("/input/")).strip("/")
    if path in ("", ".", "input"): return []                       # not everything at once
    return sorted(f for f in delivered if f == path or f.startswith(path + "/")) or sorted(f for f in delivered if os.path.basename(f) == path)

def grouped(books):
    """[(name for the log, number)]: one line for each torrent"""
    tops = {}
    for f in books: tops.setdefault(f.split("/")[0], []).append(f)
    return [(fs[0] if len(fs) == 1 else top, len(fs)) for top, fs in sorted(tops.items())]

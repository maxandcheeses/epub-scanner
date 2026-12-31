"""When passed-on books are forgotten."""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "image/app"))
from history import grouped, matching, overdue

DAY = 86400; books = {"t/a.epub", "t/b.epub", "c.epub"}
gone = {}
assert overdue(books, gone, {"c.epub"}, 0, 7) == [] and set(gone) == {"t/a.epub", "t/b.epub"}
assert overdue(books, gone, set(), 9 * DAY, 7) == [] and len(gone) == 2                       # nothing there at all: the disk is missing
assert overdue(books, gone, {"c.epub", "t/a.epub"}, 6 * DAY, 7) == [] and set(gone) == {"t/b.epub"}      # back in time
assert overdue(books, gone, {"c.epub", "t/a.epub"}, 7 * DAY, 7) == ["t/b.epub"] and not gone
gone = {"t/a.epub": 0}; assert overdue(books, gone, books, 8 * DAY, 7) == ["t/a.epub"] and not gone      # back, but was gone long enough
gone = {"c.epub": 0}; assert overdue(books, gone, {"x"}, 99 * DAY, None) == [] and not gone              # never
gone = {}; assert overdue(books, gone, {"c.epub"}, 0, 0) == ["t/a.epub", "t/b.epub"] and not gone        # at once
assert matching(books, "/input/t/") == ["t/a.epub", "t/b.epub"] and matching(books, "b.epub") == ["t/b.epub"] and matching(books, "t/a.epub") == ["t/a.epub"]
assert not any(matching(books, w) for w in ("", "/", ".", "/input", "/input/", "..", "x", "a"))
assert grouped(["c.epub", "t/a.epub", "t/b.epub"]) == [("c.epub", 1), ("t", 2)]
print("history: ok")

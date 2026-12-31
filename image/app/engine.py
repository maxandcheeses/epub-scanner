"""Runs the detectors on a file and, for EPUBs and zips, on every file inside. Only reads; nothing is run or unpacked to disk."""
import io, os, stat, zipfile
import detectors
from common import DAMAGED, IGNORED, TRUSTED
from item import PAGES, Item, ext

def examine(item, rules, skip):
    return [f for d in detectors.ALL if d.__name__.split(".")[-1] not in skip for f in d.detect(item, rules)]

def inside(z, name, depth, rules, skip):
    entries = z.infolist()
    if len(entries) > rules.files_max or sum(i.file_size for i in entries) > rules.unpacked_max: return [("zip_bomb", f"unpacks to far too much: {name}")]
    out, pages, names = [], False, {i.filename.lower() for i in entries}
    for i in entries:
        if i.is_dir(): continue
        where = f"{name} > {i.filename}" if depth else i.filename
        if i.flag_bits & 1: out.append(("password", f"password-protected: {where}")); continue
        if stat.S_ISLNK(i.external_attr >> 16): out.append(("file_link", f"link inside: {where}"))
        if ext(i.filename) in PAGES | {"xml"} and not i.filename.startswith("META-INF/"): pages = True
        def read(n, i=i):
            with z.open(i) as h: return h.read(n)
        try:
            item = Item(i.filename, where, i.file_size, read, inside=True)
            out += examine(item, rules, skip)
            if item.type == "zip" and item.ext not in ("thmx", "docx", "xlsx", "odt"):
                if depth < 2 and i.file_size <= 300 << 20:
                    try: out += inside(zipfile.ZipFile(io.BytesIO(z.read(i))), where, depth + 1, rules, skip)
                    except zipfile.BadZipFile: out.append((DAMAGED, f"unreadable: {where}"))
                else: out.append(("too_deep", f"too deep or big to look inside: {where}"))
        except Exception as e: out.append((DAMAGED, f"unreadable: {where} ({type(e).__name__})"))
    if ext(name) == "epub" and "structure" not in skip:
        if not pages: out.append(("no_book_text", f"no book text inside: {name}"))
        elif "meta-inf/container.xml" not in names: out.append(("no_container", f"not built like an EPUB (no container.xml): {name}"))
    return out

def check(path, rules, digest="", known_as=""):
    """All findings for a file on disk: [(kind, explanation)]. known_as is its path in the input folder, for the exceptions."""
    try:
        action, skip = rules.exception(known_as or os.path.basename(path), digest)
        st, name = os.lstat(path), os.path.basename(path)
        if not stat.S_ISREG(st.st_mode): return [(DAMAGED, "not a normal file")]
        if action: return [(IGNORED if action == "ignore" else TRUSTED, "by an exception in rules.toml")]
        if not st.st_size: return [(DAMAGED, "empty")]
        with open(path, "rb") as h:
            def read(n): h.seek(0); return h.read(n)
            item = Item(name, name, st.st_size, read, digest=digest)
            out = examine(item, rules, skip)
            if item.type == "zip" or item.ext == "epub":
                try: out += inside(zipfile.ZipFile(h), name, 0, rules, skip)
                except zipfile.BadZipFile: out.append((DAMAGED, "not a readable EPUB/zip"))
            if item.ext == "epub" and "structure" not in skip and item.head[30:58] != b"mimetypeapplication/epub+zip": out.append(("zip_order", "doesn't begin like the EPUB standard says"))
        return rules.act(out)
    except OSError as e: return [(DAMAGED, f"can't be read: {e.strerror}")]
    except Exception as e: return [(DAMAGED, f"check failed: {e!r}"[:200])]

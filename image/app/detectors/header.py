"""The first bytes: what a file really is, whatever its name says."""
import re
EXPECTED = {"png": "png", "jpg": "jpg", "jpeg": "jpg", "gif": "gif", "pdf": "pdf"}
MEDIA = {"mkv", "mp4", "avi", "mov", "webm", "wmv", "mp3", "m4a", "m4b", "wav", "flac", "ogg"}
ARCHIVES = ("zip", "rar", "7z", "gz", "bz2", "xz", "tar")
SCRIPT = re.compile(rb"^\s*(?:\xef\xbb\xbf)?(?:rem\s|@echo|::|powershell|cmd(?:\.exe)?\s|start\s|on error resume|set-|add-type|<script|<job)", re.I)

def disguised(item):
    """Named like a picture or PDF, but it is something without a known header"""
    return item.ext in EXPECTED and item.size > 0 and not item.type and item.head.strip(b"\0") != b"" and b"%PDF" not in item.head

def detect(item, rules):
    for magic, what in rules.headers:
        if item.head.startswith(magic): yield "program", f"{what}: {item.where}"; return
    if item.ext in MEDIA and item.type in ARCHIVES: yield "disguised_archive", f"archive disguised as .{item.ext}: {item.where}"
    elif item.type == "tar" and item.ext != "tar": yield "disguised_archive", f"archive disguised as .{item.ext}: {item.where}"
    elif disguised(item) and SCRIPT.search(item.head): yield "disguised_script", f"script disguised as .{item.ext}: {item.where}"
    elif item.type in ("rar", "7z", "gz", "bz2", "xz") and item.ext not in ("svgz", "emz", "wmz"): yield "closed_archive", f"archive this can't look inside: {item.where}"
    elif item.ext in EXPECTED and item.type in ("zip", "office"): yield "misnamed_file", f"{item.type} file named .{item.ext}: {item.where}"

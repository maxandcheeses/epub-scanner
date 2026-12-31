"""One file to examine, on disk or inside an EPUB."""
import os

PAGES, PICTURES, FONTS = {"html", "xhtml", "htm", "svg"}, {"png", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff"}, {"ttf", "otf", "woff", "woff2"}
XML = PAGES | {"xml", "opf", "ncx"}
TYPES = [(b"\x89PNG", "png"), (b"\xff\xd8", "jpg"), (b"GIF8", "gif"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"), (b"\x1f\x8b", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ", "xz"), (b"\xd0\xcf\x11\xe0", "office")]

def ext(name):
    return os.path.splitext(name)[1].lower().lstrip(".")

def identify(head):
    """The type according to the contents, or '' if unknown"""
    if head[257:262] == b"ustar": return "tar"
    return next((t for magic, t in TYPES if head.startswith(magic)), "")

class Item:
    def __init__(self, name, where, size, read, inside=False, digest=""):
        self.name, self.where, self.size, self.inside, self.digest = os.path.basename(name), where, size, inside, digest
        self.ext, self.read, self._body = ext(name), read, None
        self.head = read(1100); self.type = identify(self.head)
    def body(self):
        """Up to 8 MB of the contents"""
        if self._body is None:
            self._body = self.read(8 << 20)
            if self.ext in XML and self._body[:2] in (b"\xff\xfe", b"\xfe\xff"): self._body = self._body.decode("utf-16", "replace").encode()
        return self._body

"""Telling words and code in the contents."""
import html, re
from urllib.parse import unquote
from common import ADVERT, BAD, DOUBT
from item import FONTS, PAGES, PICTURES
from .header import disguised
REMOTE = re.compile(rb"<(?:script|iframe|embed|object)\b[^<>]*(?:src|data)\s*=\s*[\"']\s*(?:https?:)?//", re.I)
ENTITY = re.compile(rb"<!ENTITY\s+(?:%\s+)?[^\s<>]+\s+(?:SYSTEM|PUBLIC)\b")
XML = PAGES | {"xml", "opf", "ncx"}
TRACKING = [(re.compile(p, re.I), what) for p, what in (
    (rb"<meta\b[^<>]*http-equiv\s*=\s*[\"']?\s*refresh", "sends you to another page"),
    (rb"<form\b", "has a form"),
    (rb"<(?:img|image)\b[^<>]*(?:src|href)\s*=\s*[\"']\s*(?:https?:)?//", "loads a picture from the internet"),
    (rb"(?:src|href|data)\s*=\s*[\"']\s*(?:\\\\|smb:|file:\\\\)", "points to a network share"))]
CIPHER = re.compile(rb"CipherReference\b[^<>]*?\bURI\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
PDF = re.compile(rb"/Launch\b|/JavaScript\b|/EmbeddedFile\b")
MACROS = re.compile(rb"_\0V\0B\0A\0|\\objdata")

def text(m): return m[0].decode("utf8", "replace")

def outside(uri):
    """Does this path in encryption.xml leave the book? (CVE-2026-25636 in calibre before 9.2)"""
    p = unquote(html.unescape(uri.decode("utf8", "replace"))).replace("\\", "/").strip()
    depth = 0
    for part in p.split("/"):
        depth += -1 if part == ".." else 0 if part in ("", ".") else 1
        if depth < 0: return True
    return p.startswith("/") or bool(re.match(r"[a-z][a-z0-9+.-]*:", p, re.I))

def detect(item, rules):
    if item.type in ("zip", "png", "jpg", "gif") or item.ext in FONTS: return        # compressed: the files inside a zip are looked at one by one
    if item.ext in PICTURES and item.ext != "svg" and not disguised(item): return
    body = item.body()
    if item.ext in XML and body[:2] in (b"\xff\xfe", b"\xfe\xff"): body = body.decode("utf-16", "replace").encode()
    if item.ext in XML and ENTITY.search(body): yield DOUBT, f"loads an outside file (XML entity): {item.where}"
    if item.name.lower() == "encryption.xml":
        for a, b in CIPHER.findall(body):
            if outside(a or b): yield BAD, f"encryption.xml points outside the book: {item.where}"; break
    if m := rules.s_malware.search(body): yield BAD, f"contains '{text(m)}': {item.where}"
    if (item.ext == "js" or disguised(item)) and (m := rules.s_code.search(body)): yield BAD, f"code with '{text(m)}': {item.where}"
    if item.ext in PAGES:
        if m := rules.s_pages.search(body): yield DOUBT, f"page with '{text(m)}': {item.where}"
        if REMOTE.search(body): yield DOUBT, f"page that loads a script or frame from the internet: {item.where}"
        for pattern, what in TRACKING:
            if pattern.search(body): yield DOUBT, f"page that {what}: {item.where}"
        for a in rules.adverts:
            if a.quick.search(body): yield ADVERT, f"{a.name}, in {item.where}"
    if item.type == "pdf" and PDF.search(body): yield DOUBT, f"PDF with a script, attachment or program start: {item.where}"
    if (item.type == "office" or item.ext == "rtf") and not item.inside and MACROS.search(body): yield DOUBT, f"document with macros or embedded objects: {item.where}"

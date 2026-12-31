"""Where the links in a book lead. Only reads them; nothing is opened."""
import html, re
from urllib.parse import unquote, urlsplit
from item import PAGES, ext

LINK = re.compile(rb"<(?:a|area)\b[^<>]*?\bhref\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.I)
HARMLESS = re.compile(r"javascript:\s*(?:void\s*\(?\s*0?\s*\)?|return\s+(?:false|true)|//)?\s*;?\s*$", re.I)      # does nothing
NUMERIC = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|\d{8,10}|0x[0-9a-f]+")
# Not here: links that show one site and open another. 8% of real books have them (publishers that moved, titles like "Mr. Mercedes").
WHAT = {"link_script": "link that runs a script", "link_data": "link with a page hidden in it", "link_program": "link to a program or archive",
        "link_number": "link to a numeric address", "link_two_sites": "link with two sites in it", "link_short": "shortened link"}

def local(host): return host in ("localhost", "0.0.0.0", "::1") or host.startswith("127.")

def judge(href, rules):
    """What is odd about a link: keys of WHAT"""
    href = re.sub(r"[\x00-\x1f]", "", html.unescape(href)).strip()          # readers ignore these, so 'java\nscript:' works too
    low = href.lower()
    if low.startswith("javascript:"): return [] if HARMLESS.match(href) else ["link_script"]
    if low.startswith("data:"): return ["link_data"]
    if not low.startswith(("http:", "https:", "ftp:", "//")): return []
    try: u = urlsplit(href); host = (u.hostname or "").rstrip(".")
    except ValueError: return []
    odd = []
    if ext(unquote(u.path)) in rules.link_files: odd.append("link_program")
    if (NUMERIC.fullmatch(host) or ":" in host) and not local(host): odd.append("link_number")
    if "." in unquote(u.username or ""): odd.append("link_two_sites")                   # https://bank.com@other.com opens other.com
    if host.removeprefix("www.") in rules.link_short: odd.append("link_short")
    return odd

def detect(item, rules):
    if item.ext not in PAGES: return
    seen = set()
    for a, b in LINK.findall(item.body()):
        href = (a or b).decode("utf8", "replace")
        for kind in judge(href, rules):
            if kind not in seen: seen.add(kind); yield kind, f"{WHAT[kind]} ({href.strip()[:120]}): {item.where}"

"""Finds adverts that others put into a book, and makes a copy of the book without them.
The [[adverts]] rules in rules.toml say what to look for. Only a small, complete block is ever cut out; if it isn't clear where
an advert begins and ends, it stays, and that is reported."""
import collections, html, re, zipfile
import xml.etree.ElementTree as ET
from item import ext

PAGES = {"html", "xhtml", "htm"}
BLOCKS = "div|p|aside|section|blockquote|center|table|h[1-6]|footer"
INLINE = r"(?:</?(?:a|b|i|em|strong|span|font|u|small)\b[^<>]*>)*"
GAP = r"(?:\s|&nbsp;|&#160;|</?(?:a|b|i|em|strong|span|font|u|small)\b[^<>]*>|<br\b[^<>]*>)*"
MARK = "\ue000"            # where a stamp was; not used in books
EMPTIED = re.compile(rf"<(a|b|i|em|strong|span|font|u|small|p|div|center|h[1-6])\b(?![^<>]*\b(?:id|name)\s*=)[^<>]*(?<!/)>(?:\s|&nbsp;|&#160;|<br\b[^<>]*>)*{MARK}(?:\s|{MARK}|&nbsp;|&#160;|<br\b[^<>]*>)*</\1\s*>", re.I)
OPEN = re.compile(rf"<({BLOCKS})\b[^<>]*>", re.I)

class Rule:
    def __init__(self, r):
        self.name, self.remove, self.max = r["name"], bool(r.get("remove", True)), int(r.get("max_chars", 300))
        label, words = r.get("label", ""), [w for w in r.get("words", []) if w]
        exact = sorted((x for x in r.get("exact", []) if x.strip()), key=len, reverse=True)
        if not label and not words and not exact: raise ValueError(f"advert rule '{self.name}' needs a label, words or exact")
        if any(len(w) < 5 for w in words + exact) or (label and len(label) < 5): raise ValueError(f"advert rule '{self.name}': a label or word needs at least 5 characters")
        self.label = re.compile(rf"<!--\s*{re.escape(label)}\s*-->", re.I) if label else None
        self.words = re.compile("|".join(map(re.escape, words)), re.I) if words else None
        spread = "|".join("".join(GAP if c == " " else (INLINE if i > 3 and x[i - 1] != " " else "") + re.escape(c) for i, c in enumerate(x)) for x in exact)      # formatting may begin or end anywhere in a stamp
        self.exact = re.compile(spread, re.I) if exact else None
        self.quick = re.compile(b"|".join([re.escape(x.encode()) for x in [label, *words] if x] + ([spread.encode()] if exact else [])), re.I)

def element(page, start):
    """The end of the element that begins at start, or None if it isn't a complete block"""
    m = OPEN.match(page, start)
    if not m or m[0].endswith("/>"): return None
    depth = 0
    for t in re.compile(rf"<(/?){m[1]}\b[^<>]*>", re.I).finditer(page, start):
        if t[0].endswith("/>"): continue
        depth += -1 if t[1] else 1
        if not depth: return t.end()
    return None

def plain(markup): return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^<>]*>", " ", markup))).strip()

def blocks(page, rule):
    """(start, end) of each advert, and how many were found but can't be cut out safely"""
    cut, unclear = [], 0
    if rule.label:
        for m in rule.label.finditer(page):                    # the label, and the block right after it
            start = m.end() + len(page[m.end():]) - len(page[m.end():].lstrip()); end = element(page, start)
            if end and len(plain(page[start:end])) <= rule.max and "<!--" not in page[start:end] and not re.search(r"<(?:img|svg|image)\b", page[start:end], re.I): cut.append((m.start(), end))
            else: unclear += 1
    if rule.words:
        for m in rule.words.finditer(page):                    # the smallest block with the words in it, if it holds little else
            if any(a <= m.start() < b for a, b in cut): continue
            if page.rfind("<", 0, m.start()) > page.rfind(">", 0, m.start()) and not re.search(r"<a\b[^<>]*$", page[:m.start()], re.I): continue      # in a tag that isn't a link: not shown
            for o in reversed(list(OPEN.finditer(page, 0, m.start()))):
                end = element(page, o.start())
                if end and end > m.start(): break
            else: unclear += 1; continue
            if len(plain(rule.words.sub("", page[o.start():end]))) <= rule.max and not re.search(r"<(?:img|svg|image)\b", page[o.start():end], re.I): cut.append((o.start(), end))
            else: unclear += 1
    return cut, unclear

def stamps(page, rule):
    """The page without the exact texts of a rule, and those texts. Tags stay, except around what is empty now."""
    if not rule.exact or MARK in page: return page, []
    texts = []
    def cut(m):
        if page.rfind("<", 0, m.start()) > page.rfind(">", 0, m.start()): return m[0]            # in a tag: not shown
        t = page.rfind("<title", 0, m.start())
        if t > page.rfind("</title", 0, m.start()) and not (page[page.find(">", t) + 1:m.start()] + page[m.end():page.find("</title", m.end())]).strip(): return m[0]      # a page needs a title
        texts.append(plain(m[0])); return MARK + "".join(tag + MARK for tag in re.findall(r"<[^<>]*>", m[0]))
    new, n = rule.exact.sub(cut, page), 1
    while n: new, n = EMPTIED.subn(MARK, new)
    return re.sub(MARK + "+", lambda m: " " if new[m.start() - 1:m.start()].isalnum() and new[m.end():m.end() + 1].isalnum() else "", new), texts

def summary(removed):
    """[(page, text, times)]: a stamp that is in a book more than 10 times becomes one line"""
    count, out, seen = collections.Counter(t for _, t in removed), [], set()
    for page, text in removed:
        if count[text] <= 10: out.append((page, text, 1))
        elif text not in seen: seen.add(text); out.append((page + " and further", text, count[text]))
    return out

def parses(page):
    if "<!ENTITY" in page.upper(): return False
    try: ET.fromstring(re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\w+);)\w+;", " ", page).encode()); return True
    except ET.ParseError: return False

def clean_page(data, rules):
    """The page without adverts, the text of each one cut out, how many had to stay"""
    if not any(r.quick.search(data) for r in rules): return data, [], 0
    try: page = data.decode("utf8")
    except UnicodeDecodeError: return data, [], 1
    cut, unclear = [], 0
    for r in rules:
        c, u = blocks(page, r); unclear += u
        cut += [x for x in c if not any(a < x[1] and x[0] < b for a, b in cut)]
    new, at = "", 0
    for a, b in sorted(cut): new += page[at:a]; at = b
    new += page[at:]; texts = [plain(page[a:b]) for a, b in sorted(cut)]
    for r in rules: new, more = stamps(new, r); texts += more
    if not texts: return data, [], unclear
    if parses(page) and not parses(new): return data, [], unclear + len(texts)
    return new.encode("utf8"), texts, unclear

def clean(src, dst, rules):
    """Writes src without adverts to dst. Returns ([(page, text) of each advert cut out], how many had to stay). Everything else in the book stays exactly the same."""
    rules = [r for r in rules if r.remove]; removed, left, changed = [], 0, {}
    with zipfile.ZipFile(src) as z, zipfile.ZipFile(dst, "w") as out:
        out.comment = z.comment
        for i in z.infolist():
            data = z.read(i)                                    # also checks that it isn't damaged
            if ext(i.filename) in PAGES:
                new, texts, stay = clean_page(data, rules); removed += [(i.filename, t) for t in texts]; left += stay
                if texts: changed[i.filename] = data = new
            info = zipfile.ZipInfo(i.filename, i.date_time); info.compress_type = i.compress_type if i.compress_type in (0, 8) else 8
            info.external_attr, info.create_system = i.external_attr, i.create_system
            out.writestr(info, data)
    with zipfile.ZipFile(src) as a, zipfile.ZipFile(dst) as b:
        if a.namelist() != b.namelist() or any(x.CRC != y.CRC for x, y in zip(a.infolist(), b.infolist()) if x.filename not in changed): raise ValueError("the copy without adverts isn't right")
    return removed, left

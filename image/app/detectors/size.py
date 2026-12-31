"""EPUBs that are too small or too big to be a normal book."""

def human(n): return f"{n / 1024**2:.0f} MB" if n >= 10 * 1024**2 else f"{n / 1024:.1f} KB"

def detect(item, rules):
    if item.ext != "epub": return
    if item.size < rules.epub_min: yield "too_small", f"very small for an EPUB ({human(item.size)}): {item.where}"
    elif item.size > rules.epub_max: yield "too_big", f"very big for an EPUB ({human(item.size)}): {item.where}"

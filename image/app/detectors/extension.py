"""File names that don't belong with books."""
from common import BAD, DOUBT

def detect(item, rules):
    if "\u202e" in item.name: yield DOUBT, f"name written to hide its real ending: {item.where}"
    if item.name.lower() in rules.ext_ignore or not item.size: return
    if item.ext in rules.ext_malware: yield BAD, f"script or shortcut (.{item.ext}): {item.where}"
    elif item.ext in rules.ext_suspicious: yield DOUBT, f"doesn't belong with books (.{item.ext}): {item.where}"

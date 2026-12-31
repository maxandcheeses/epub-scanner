"""File names that don't belong with books."""

def detect(item, rules):
    if "\u202e" in item.name: yield "hidden_ending", f"name written to hide its real ending: {item.where}"
    if item.name.lower() in rules.ext_ignore or not item.size: return
    if item.ext in rules.ext_malware: yield "script_file", f"script or shortcut (.{item.ext}): {item.where}"
    elif item.ext in rules.ext_suspicious: yield "unusual_file", f"doesn't belong with books (.{item.ext}): {item.where}"

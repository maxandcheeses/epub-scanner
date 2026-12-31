"""Files known to be malware, by SHA-256."""
import hashlib
from common import BAD
from item import FONTS, PAGES, PICTURES

def detect(item, rules):
    digest = item.digest
    if not digest and item.size <= 8 << 20 and (item.ext not in PAGES | PICTURES | FONTS or (item.ext in PICTURES and not item.type)): digest = hashlib.sha256(item.body()).hexdigest()
    if digest in rules.fingerprints: yield BAD, f"known malware: {item.where}"

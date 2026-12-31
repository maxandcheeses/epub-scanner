"""Each detector looks at one aspect of a file: detect(item, rules) gives (kind, explanation) for whatever is wrong."""
from . import extension, fingerprint, header, links, size, strings
ALL = [fingerprint, header, extension, size, strings, links]

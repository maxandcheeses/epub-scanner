"""Each detector looks at one aspect of a file: detect(item, rules) gives (check, explanation) for whatever is wrong.
What then happens is set for each check under [actions] in rules.toml."""
from . import extension, fingerprint, header, links, size, strings
ALL = [fingerprint, header, extension, size, strings, links]

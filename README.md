<img src="icon.svg" width="96" alt="">

# EPUB scanner
A container that sleeps until downloads arrive in `/input`, checks them, and copies EPUBs that pass to `/output`, where Calibre-Web imports them.

- **Passes:** copied to the output, once each. The download stays where it is.
- **Malware** (programs, shortcuts, scripts, also when disguised as pictures or PDFs, inside EPUBs or next to them): moved to `/quarantine`.
- **Can't be vouched for** (damaged, locked, no book in it): stays where it is, not passed on.

    docker exec epub-scanner scanner list          # quarantined and held back
    docker exec epub-scanner scanner release ID    # let one through

    docker exec epub-scanner scanner check /input  # only report, change nothing

**What to look for** is in `rules.toml` (in the `/config` folder; made at the first start). Saving a change to a check checks everything again.

| Detector (`image/app/detectors/`) | Looks at |
|---|---|
| `fingerprint.py` | known malware, by SHA-256 |
| `header.py` | the first bytes: what a file really is |
| `extension.py` | file names that don't belong with books |
| `size.py` | EPUBs that are too small or too big |
| `strings.py` | telling words and code, outside files (XML entities, `encryption.xml`), forms, redirects, remote pictures |
| `links.py` | links that run scripts, or lead to programs or bare IP addresses |

`engine.py` runs them on every file, also inside EPUBs and zips, and checks that an EPUB is built like one. Raise `ENGINE` in `rules.py` after changing a detector.

**What happens** is set for each check under `[actions]` in `rules.toml`:

| Action | Effect |
|---|---|
| `quarantine` | moved out of the downloads |
| `hold` | not passed on until you release it; the download stays |
| `log` | mentioned in the log, and passed on |
| `off` | nothing |

    [actions]
    link_short = "off"
    form = "log"

Checks you leave out keep their built-in action. Damaged books are always held.

**Passed on once.** A book isn't passed on twice, also if you delete it in Calibre. It is forgotten, and passed on again if it comes back, when its download has been gone for `forget_after_days` (7) under `[history]` in `rules.toml`, or by hand:

    docker exec epub-scanner scanner forget "Some torrent/book.epub"      # or a folder, or just the file name

**Adverts** (`adverts.py`): books are passed on without the adverts described by the `[[adverts]]` rules. The download keeps them. A rule with `exact` cuts only that text, also inside a sentence. With `label` or `words`, a block is only cut out if it is complete and holds little else; otherwise the advert stays and the log says so.

    docker exec epub-scanner scanner clean IN.epub OUT.epub   # a copy without adverts

**Exceptions** (`exempt.py`): `[[exceptions]]` rules name files by `file`, `folder`, `pattern`, `regex`, `extension` or `sha256`, and `ignore` them, `trust` them, or `skip` some detectors.

**Every change is recorded** in `/logs/changes.log`: quarantined, passed on, advert removed (with its text), released, put back, rules changed. `docker exec epub-scanner scanner log 50` shows the last 50.

`compose.example.yaml` has `WATCH` (`inotify`, `polling` or `both`) and `POLL_EVERY` in seconds.

## Install
Copy [`compose.example.yaml`](compose.example.yaml) to `compose.yaml` and follow the steps at its top. It has the scanner and, as an example, Calibre-Web NextGen. The image is `ghcr.io/maxandcheeses/epub-scanner` (amd64 and arm64).

## Test
Needs Python, Docker and root, because the test files get the container's owner:

    python3 tests/fixtures.py tests/fx && sudo bash tests/container.sh both     # or: inotify, polling 3

The files are harmless look-alikes. CI does this for every push.

## New rules
The Claude Code agent `ebook-threat-researcher` (`.claude/agents/`) looks for new malware tricks, reader flaws and adverts, tests rules for them, and opens a pull request. It never merges or deploys.

## Versions
Every push to `main` that changes more than texts and passes the tests is published as `<date>.<build number>` (for example `2026.12.31.1`) and as `latest`, with a GitHub release. `docker exec epub-scanner scanner version` shows which one is running. Pull requests are tested and built, not published.

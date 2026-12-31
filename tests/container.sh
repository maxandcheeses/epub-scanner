#!/bin/bash
# Usage: container.sh [both|inotify|polling] [seconds between polls]
# Tests the container on harmless look-alikes (tests/fx, from fixtures.py), with the limits from compose.yaml
H=$(cd "$(dirname "$0")/.." && pwd); X=$H/tests/fx; M=${1:-both}; P=${2:-3600}; T=epub-scanner-test-$M; fails=0
ok() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fails=1; fi; }
until_() { for _ in $(seq 40); do eval "$1" && return 0; sleep 1; done; return 1; }
docker build -q -t epub-scanner:test-$M "$H/image" > /dev/null || exit 1
mkdir -p "$X"/{out,q,state,config,logs}; mv "$X/detect" "$X/../detect"; mkdir "$X/../later"; mv "$X/ads" "$X/exc" "$X/../later/"; chown -R 99:100 "$X/../later"
sed -e 's/^epub_max_mb.*/epub_max_mb = 0.3/' -e "s/^  \"b89242ba[0-9a-f]*/  \"$(printf 'known bad test file' | sha256sum | cut -c1-64)/" "$H/image/app/rules.toml" > "$X/config/rules.toml"
e() { printf '\n[[exceptions]]\n%s\naction = "%s"\n%s\n' "$1" "$2" "${3:-}" >> "$X/config/rules.toml"; }
e 'folder = "exc/ignore me"' ignore; e 'folder = "exc/trusted"' trust; e "sha256 = \"$(sha256sum "$X/../later/exc/by hash.epub" | cut -c1-64)\"" trust; e 'pattern = "*/samples/*.epub"' ignore
e 'folder = "exc/skip size"' skip 'detectors = ["size"]'; e 'extension = "vbs"' ignore; e 'regex = "^nothing[0-9]"' ignore
det=$(docker run --rm --network none -v "$X/config:/config:ro" -v "$X/../detect:/d:ro" epub-scanner:test-$M scanner check /d 2>/dev/null); echo "$det" | sed 's/^/    /'
d() { ok "detector: $1" 'echo "$det" | grep -A1 "^'"$2  $3"'" | grep -q "'"$4"'"'; }
d size-small DOUBTFUL size-small.epub "very small"; d size-big DOUBTFUL size-big.epub "very big"; d header MALWARE header.epub "Windows program"; d extension MALWARE extension.epub "script or shortcut"
d strings MALWARE string.epub EICAR; d "strings in pages" DOUBTFUL page.epub vbscript; d "remote script" DOUBTFUL remote.epub "from the internet"; d fingerprint MALWARE fingerprint.epub "known malware"; d structure DOUBTFUL nocontainer.epub "no container.xml"
d "archive as video" MALWARE video.epub "disguised as .mkv"; d autoit MALWARE autoit.epub "script or shortcut"; d "encryption.xml" MALWARE cipher.epub "outside the book"; d entity DOUBTFUL entity.epub "XML entity"; d "entity in UTF-16" DOUBTFUL entity16.epub "XML entity"
d refresh DOUBTFUL refresh.epub "another page"; d form DOUBTFUL form.epub "has a form"; d "remote picture" DOUBTFUL picture.epub "picture from the internet"; d "network share" DOUBTFUL share.epub "network share"; d "order of the zip is only a note" NOTE order.epub "EPUB standard"
d "link that runs a script" DOUBTFUL link-script.epub "runs a script"; d "link with a hidden page" DOUBTFUL link-data.epub "hidden in it"; d "link to a program" DOUBTFUL link-program.epub "to a program"; d "link to a number" DOUBTFUL link-number.epub "numeric address"; d "link in UTF-16" DOUBTFUL link16.epub "numeric address"
d "short link is only a note" NOTE link-note.epub "shortened link"; d "two sites in a link is only a note" NOTE link-note.epub "two sites"
act() { docker run --rm --network none -v "$X/config:/config:ro" -v "$X/../detect:/d:ro" -e A="$1" --entrypoint sh epub-scanner:test-$M -c 'mkdir /tmp/c; { sed "/^\[actions\]/,/^zip_order/d" /config/rules.toml; printf "\n[actions]\n$A\n"; } > /tmp/c/rules.toml; CONFIG=/tmp/c scanner check /d' 2>&1; }
new=$(act 'form = "quarantine"\nlink_script = "log"\nheader_typo_free = 1' ); ok "actions: an unknown check is refused" 'echo "$new" | grep -q "unknown check in .actions.: header_typo_free"'
new2=$(act 'form = "delete-it"'); ok "actions: an unknown action is refused" 'echo "$new2" | grep -q "can be quarantine, hold, log, off, not: form"'
new=$(act 'form = "quarantine"\nlink_script = "log"\nscript_file = "hold"\nlink_program = "off"')
n() { echo "$new" | grep -A1 "^$1  $2" | grep -q "$3"; }
ok "actions: each can be changed, the others keep theirs" 'n MALWARE form.epub "has a form" && n NOTE link-script.epub "runs a script" && n DOUBTFUL extension.epub "script or shortcut" && ! echo "$new" | grep -q "  link-program.epub" && n MALWARE header.epub "Windows program" && n DOUBTFUL picture.epub "picture"'
old=$(docker run --rm --network none -v "$X/config:/config:ro" -v "$X/../detect:/d:ro" --entrypoint sh epub-scanner:test-$M -c 'mkdir /tmp/c; sed -e "/^\[links\]/,/^shorteners/d" -e "/^\[actions\]/,/^zip_order/d" /config/rules.toml > /tmp/c/rules.toml; ! grep -qE "^(shorteners|zip_order)" /tmp/c/rules.toml && CONFIG=/tmp/c scanner check /d/link-program.epub' 2>&1)
ok "a rules file from before the link rules still works" 'echo "$old" | grep -q "to a program"'
stamp=$(docker run --rm --network none -v "$X/config:/config:ro" -v "$X/../detect:/d:ro" --entrypoint sh epub-scanner:test-$M -c 'scanner clean /d/amber.epub /tmp/o.epub; for p in a t u; do python3 -c "import zipfile;print(zipfile.ZipFile(\"/tmp/o.epub\").read(\"$p.xhtml\").decode())"; done' 2>&1); echo "$stamp" | sed 's/^/    /'
ok "exact stamps are cut out of sentences, nothing else changes" 'echo "$stamp" | grep -qF "<body><p>One.</p><p>He reached above  the watchman.</p><p>end start</p><p id=\"k\"></p><p>He liked amber &amp; the ABC.</p></body>" && echo "$stamp" | grep -qF "<title>A Book</title>" && echo "$stamp" | grep -qF "<title>ABC Amber LIT Converter</title>"'
ok "detector: clean books and innocent words pass" 'echo "$det" | grep -qE "[ :]6 clean" && ! echo "$det" | grep -qE "  (clean|harmless words|fonts|link-ok).epub"'
mv "$X/evil" "$X/torrents/"; echo '["ok/ad.epub"]' > "$X/state/delivered.json"; chown -R 99:100 "$X"
printf half > "$X/torrents/ok/part.epub.!qB"
start() { docker run -d --name $T --init --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges -m 3g -e EVERY=2 -e WATCH=$M -e POLL_EVERY=$P -v "$X/torrents:/input" -v "$X/out:/output" -v "$X/q:/quarantine" -v "$X/state:/state" -v "$X/config:/config" -v "$X/logs:/logs" epub-scanner:test-$M > /dev/null 2>&1; }
trap 'docker rm -f $T > /dev/null' EXIT
sed -i "s/^forget_after_days.*/forget_after_days = 0.0002/" "$X/config/rules.toml"      # 17 seconds
start; until_ '[ -n "$(ls "$X/out")" ]'; sleep 5; docker logs $T 2>&1 | sed 's/^/    /'
ok "only the safe book is passed on" '[ "$(ls "$X/out")" = "good book'"'"'s (1) name.epub" ]'
ok "it is an exact copy, and the download stays" 'cmp "$X/out/"*.epub "$X/torrents/ok/"good*.epub'
ok "9 malicious files quarantined" '[ "$(ls "$X/q" | grep -c quarantined)" = 9 ] && [ -z "$(find "$X/torrents/bad" "$X/torrents/evil" -type f)" ]'
ok "doubtful, damaged and other files stay" '[ "$(find "$X/torrents/ok" "$X/torrents/doubt" -type f | wc -l)" = 10 ]'
a() { docker exec $T stat -c %Y /tmp/alive; }; until_ "docker logs $T 2>&1 | grep -q '^idle'"; sleep 3; one=$(a); sleep 9; [ $M = polling ] || ok "idle when there is nothing to do" '[ "$(a)" = "$one" ]'
list=$(docker exec $T scanner list); echo "$list" | sed 's/^/    /'
ok "empty and damaged EPUBs held back" 'echo "$list" | grep -q "^HELD BACK: 2"'
id=$(echo "$list" | grep doubt/empty.epub | awk '{print $1}'); docker exec $T scanner release "$id" > /dev/null
ok "releasing a held book passes it on" 'until_ "[ -f \"$X/out/empty.epub\" ]"'
id=$(echo "$list" | grep bad/info.png | awk '{print $1}'); docker exec $T scanner release "$id" > /dev/null
ok "releasing from quarantine puts it back for good" 'until_ "[ -f \"$X/torrents/bad/info.png\" ]" && sleep 7 && [ -f "$X/torrents/bad/info.png" ]'
rm "$X/out/"*; docker restart -t 5 $T > /dev/null; sleep 8
ok "nothing passed on twice after a restart" '[ -z "$(ls "$X/out")" ]'
cp "$X/torrents/ok/ad.epub" "$X/torrents/ok/new ad.epub"; echo old > "$X/out/new ad.epub"; sleep 7
ok "a waiting book with the same name isn't overwritten" '[ "$(cat "$X/out/new ad.epub")" = old ]'
rm "$X/out/new ad.epub"; ok "it follows once that is imported, adverts and all" 'until_ "cmp -s \"$X/out/new ad.epub\" \"$X/torrents/ok/ad.epub\""'
mkdir -p "$X/torrents/new/deep/er"; cp "$X/torrents/ok/"good*.epub "$X/torrents/new/deep/er/deep.epub"
ok "wakes for a new folder" 'until_ "[ -f \"$X/out/deep.epub\" ]"'
rm "$X/out/deep.epub"; docker exec $T scanner forget "/input/new/deep" | sed 's/^/    /'
ok "forget: a folder is passed on again when asked" 'until_ "[ -f \"$X/out/deep.epub\" ]"'
ok "forget: not everything, and nothing unknown" '! docker exec $T scanner forget /input/ >/dev/null 2>&1 && ! docker exec $T scanner forget "no such book" >/dev/null 2>&1'
D="$X/torrents/new/deep/er/deep.epub"; rm "$X/out/deep.epub"; mv "$D" "$X/kept"; sleep 5; mv "$X/kept" "$D"; sleep 7
ok "a download that was gone for a moment isn't passed on again" '[ ! -e "$X/out/deep.epub" ]'
mv "$D" "$X/kept"; sleep 23; mv "$X/kept" "$D"
ok "a download that was gone for long is passed on again" 'until_ "[ -f \"$X/out/deep.epub\" ]"'
mv "$X/../later/ads" "$X/../later/exc" "$X/torrents/"; until_ '[ -f "$X/out/two pages.epub" ] && [ -f "$X/out/left in.epub" ] && [ -f "$X/out/stamp.epub" ]'; sleep 7
cat > "$X/cmp.py" <<'PY'
import zipfile
a, b = zipfile.ZipFile("/i/ads/two pages.epub"), zipfile.ZipFile("/o/two pages.epub")
assert a.namelist() == b.namelist(); assert [i.compress_type for i in a.infolist()] == [i.compress_type for i in b.infolist()]
for n in a.namelist():
    x, y = a.read(n), b.read(n)
    if n in ("a.xhtml", "b.xhtml"): assert b"okepub" in x and b"okepub" not in y and b"noveldb" not in y and b"Fake dating" not in y and x.split(b"<!--")[0] == y[:x.index(b"<!--")] and y.endswith(x.split(b"</div>")[1])
    else: assert x == y, n
PY
ok "adverts are cut out, the rest of the book is identical" 'docker run --rm --network none -v "$X/torrents:/i:ro" -v "$X/out:/o:ro" -v "$X/cmp.py:/c.py:ro" --entrypoint python3 epub-scanner:test-$M /c.py'
ok "the download keeps its adverts" 'docker logs $T 2>&1 | grep -q "2 advert(s) removed: ads/two pages.epub"'
ok "a stamp goes, a sentence that mentions it stays" 'unzip -p "$X/out/stamp.epub" a.xhtml | grep -q "<p>One.</p><div></div><p>He read it on OceanofPDF.com.</p>"'
ok "an advert inside story text stays, the book still passes" 'cmp "$X/out/left in.epub" "$X/torrents/ads/left in.epub" && docker logs $T 2>&1 | grep -q "1 advert(s) left in: ads/left in"'
ok "exceptions: ignored files are left alone (folder, pattern, extension)" '[ -f "$X/torrents/exc/ignore me/bad.epub" ] && [ -f "$X/torrents/exc/deep/samples/x.epub" ] && [ -f "$X/torrents/exc/notes.vbs" ] && [ ! -e "$X/out/bad.epub" ] && [ ! -e "$X/out/x.epub" ]'
ok "exceptions: trusted files pass (folder, sha256)" '[ -f "$X/out/by hash.epub" ] && [ -f "$X/out/tiny.epub" ]'
ok "exceptions: skipping one detector keeps the others" '[ ! -e "$X/torrents/exc/skip size/bad.epub" ] && [ -f "$X/torrents/exc/skip size/tiny.epub" ] && ! docker exec $T scanner list | grep -q "skip size/tiny"'
mkdir "$X/torrents/locked"; cp "$X/../detect/header.epub" "$X/torrents/locked/locked.epub"; until_ 'docker logs $T 2>&1 | grep -q "BE REMOVED"'; sleep 7
ok "malware it may not remove: said once, listed once, never passed on" '[ "$(docker logs $T 2>&1 | grep -c "BE REMOVED")" = 1 ] && [ "$(docker exec $T scanner list | grep -c locked/)" = 1 ] && [ ! -e "$X/out/locked.epub" ]'
ln -s /etc/passwd "$X/torrents/ok/link.epub"; sleep 7
ok "a link out of the folder isn't followed" '[ ! -e "$X/out/link.epub" ]'
( for i in 1 2 3 4 5 6; do head -c 1000 /dev/zero >> "$X/torrents/ok/slow.epub"; sleep 1; done; cp "$X/torrents/ok/"good*.epub "$X/torrents/ok/slow.epub" )
ok "a file still being written waits until it is complete" 'until_ "cmp -s \"$X/out/slow.epub\" \"$X/torrents/ok/slow.epub\"" && [ "$(docker logs $T 2>&1 | grep -c "slow.epub")" = 1 ]'
n=$(docker logs $T 2>&1 | grep -c "^watching"); echo "broken [" >> "$X/config/rules.toml"
ok "a mistake in the rules doesn't stop it" 'until_ "docker logs $T 2>&1 | grep -q \"MISTAKE IN rules.toml\"" && [ "$(docker logs $T 2>&1 | grep -c "^watching")" = "$n" ]'
ok "a wrong exception is refused" 'docker run --rm --network none --entrypoint python3 epub-scanner:test-$M -c "import sys;sys.path.insert(0,\"/app\")
from exempt import Exemption
for x in ({\"folder\":\"/\",\"action\":\"trust\"},{\"pattern\":\"*\",\"action\":\"ignore\"},{\"file\":\"a\",\"regex\":\"b\",\"action\":\"ignore\"},{\"file\":\"a\",\"action\":\"skip\"},{\"fil\":\"a\",\"action\":\"ignore\"}):
  try: Exemption(x)
  except ValueError: continue
  sys.exit(1)"'
sed -e '$d' -e 's/^max_chars = .*/max_chars = 299/' "$X/config/rules.toml" > "$X/config/r"; cat "$X/config/r" > "$X/config/rules.toml"; b=$(ls "$X/out" | wc -l)
ok "changed rules are used at once, and nothing is passed on twice" 'until_ "[ \$(docker logs $T 2>&1 | grep -c \"^watching\") -gt $n ]" && sleep 7 && [ "$(ls "$X/out" | wc -l)" = "$b" ]'
ok "every change is in the log file" '
g() { grep -c "  $1  " "$X/logs/changes.log"; }; [ "$(g "QUARANTINED *")" = "$(grep -o "\"id\"" "$X/q/index.json" | wc -l | awk "{print \$1 + 1}")" ] && [ "$(g "ADVERT REMOVED *")" = 3 ] && grep -q "ADVERT REMOVED .*two pages.epub  | page: a.xhtml  | text: Fake dating is fun. Look up Lokepub" "$X/logs/changes.log" && [ "$(g "PASSED ON *")" = "$(docker logs $T 2>&1 | grep -c "^passed")" ] && [ "$(g "PUT BACK *")" = 1 ] && [ "$(g "RELEASED *")" = 2 ] && [ "$(g "NOT REMOVED *")" = 1 ] && [ "$(g "RULES CHANGED *")" = 1 ]'
n=$(docker logs $T 2>&1 | grep -c "^watching"); k=$(docker logs $T 2>&1 | grep -c "^checking\|^passed\|^advert"); echo "# only a comment" >> "$X/config/rules.toml"
ok "a comment in the rules doesn't check everything again" 'until_ "[ \$(docker logs $T 2>&1 | grep -c \"^watching\") -gt $n ]" && sleep 7 && ! docker logs $T 2>&1 | grep "^watching" | tail -1 | grep -q ": 0 files known" && [ "$(docker logs $T 2>&1 | grep -c "^checking\|^passed\|^advert")" = "$k" ]'
docker exec $T scanner log 40 | cut -c1-230 | sed "s/^/    /"
ok "still running without errors" '[ "$(docker inspect -f "{{.State.Running}}" $T)" = true ] && ! docker logs $T 2>&1 | grep -qiE "traceback|trying again"'
exit $fails

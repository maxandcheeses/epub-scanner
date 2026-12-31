"""Every check in the code has an action in rules.toml, and the other way round."""
import pathlib, re, tomllib
app = pathlib.Path(__file__).parent.parent / "image/app"
known = set(tomllib.loads((app / "rules.toml").read_text())["actions"])
code = "".join(p.read_text() for p in [app / "engine.py", *(app / "detectors").glob("*.py")])
used = {w for w in re.findall(r'"([a-z_]+)"', code) if w in known} | set(re.findall(r'(?:yield |append\(\(|\[\()"([a-z_]+)", f?"', code))
used |= set(re.findall(r'"(link_[a-z_]+)"', code))
if used != known: raise SystemExit(f"no action: {sorted(used - known)}; not used: {sorted(known - used)}")
print(len(known), "checks, all with an action")

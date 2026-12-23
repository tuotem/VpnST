#!/usr/bin/env python3
"""Prints the licenses of the Rust and JavaScript packages inside VpnST.app."""
import json, pathlib, subprocess, sys

root = pathlib.Path(__file__).resolve().parent.parent
target = sys.argv[1]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target], cwd=root))
packages = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

# Everything that is linked, but not build tools or test packages.
seen, todo = set(), list(meta["workspace_members"])
while todo:
    i = todo.pop()
    if i in seen:
        continue
    seen.add(i)
    todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

items = []
for i in seen - set(meta["workspace_members"]):
    p = packages[i]
    items.append((p["name"], p["version"], p["license"] or "see the license file", p["repository"] or "",
                  pathlib.Path(p["manifest_path"]).parent))

lock = json.loads((root / "apps/desktop/package-lock.json").read_text())
for path, p in lock["packages"].items():
    folder = root / "apps/desktop" / path
    if path and not p.get("dev") and not p.get("optional") and folder.is_dir():
        items.append((path.split("node_modules/")[-1], p["version"], p.get("license", "see the license file"), "", folder))

print("Software inside VpnST. OpenVPN, OpenSSL, LZ4 and LZO have their own files in this folder.\n")
for name, version, license, url, folder in sorted(items, key=lambda x: (x[0].lower(), x[1])):
    print("=" * 78, f"{name} {version}", f"License: {license}", *([url] if url else []), "", sep="\n")
    for f in sorted(folder.iterdir()):
        if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")):
            print(f"--- {f.name}", f.read_text(errors="replace").strip(), "", sep="\n")

#!/usr/bin/env python3
"""License notices for the Rust crates linked into the binary.

The apko SBOM lists APKs only, so the crates inside talos-nyckelpiga are not
in it (cargo-auditable embeds their names and versions in the binary for
scanners). This writes, from `cargo metadata`, every crate reachable from the
binary through normal (non-build, non-dev) dependencies on the image's
target, with its declared license and the license/notice files it ships.
Published as a cosign attestation next to the SBOM, like
container-dropshipping's notices attestation.

  notices.py OUT_JSON OUT_MD [TARGET ...]
"""

import json
import pathlib
import subprocess
import sys

TARGETS = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
NOTICE_PREFIXES = ("license", "licence", "copying", "notice", "unlicense", "copyright")
MAX_FILE = 256 * 1024


def metadata(target):
    subprocess.run(["cargo", "fetch", "--locked", "--target", target], check=True)
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)


def linked_packages(meta, target):
    # `cargo metadata`'s resolve graph keeps optional edges that no enabled
    # feature uses (e.g. rustls-webpki -> ring), so ask the feature-aware
    # `cargo tree` which crates are linked, and read their files from metadata.
    tree = subprocess.run(
        ["cargo", "tree", "--locked", "--target", target, "--edges", "normal",
         "--prefix", "none", "--format", "{p}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    linked = {(f[0], f[1].lstrip("v")) for f in map(str.split, tree.splitlines()) if len(f) > 1}
    return [p for p in meta["packages"] if (p["name"], p["version"]) in linked]


def notice_files(pkg):
    root = pathlib.Path(pkg["manifest_path"]).parent
    files = {}
    for f in sorted(root.iterdir()):
        if f.is_file() and f.name.lower().startswith(NOTICE_PREFIXES):
            files[f.name] = f.read_bytes()[:MAX_FILE].decode("utf-8", "replace")
    if pkg.get("license_file"):
        f = root / pkg["license_file"]
        if f.is_file():
            files[pkg["license_file"]] = f.read_text("utf-8", "replace")[:MAX_FILE]
    return files


def main(out_json, out_md, *targets):
    packages = {}
    for target in targets or TARGETS:
        for pkg in linked_packages(metadata(target), target):
            packages[pkg["id"]] = pkg
    crates = []
    for pkg in sorted(packages.values(), key=lambda p: (p["name"], p["version"])):
        crates.append(
            {
                "name": pkg["name"],
                "version": pkg["version"],
                "license": pkg.get("license") or "NOASSERTION",
                "source": pkg.get("source") or "this repository",
                "repository": pkg.get("repository"),
                "files": notice_files(pkg),
            }
        )
    missing = [c["name"] for c in crates if not c["files"] and c["source"] != "this repository"]
    with open(out_json, "w") as f:
        json.dump({"crates": crates}, f, indent=2)
        f.write("\n")
    with open(out_md, "w") as f:
        f.write(f"{len(crates)} crates across the image architectures.\n\n| Crate | Version | License | Notice files |\n|---|---|---|---|\n")
        for c in crates:
            f.write(f"| {c['name']} | {c['version']} | {c['license']} | {', '.join(c['files']) or '—'} |\n")
        if missing:
            f.write(f"\nNo license file shipped (declared license only): {', '.join(missing)}\n")
    print(f"notices: {len(crates)} crates, {len(missing)} without license files")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])

#!/usr/bin/env python3
"""Verify a native release matrix, then write or check its manifests."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import tarfile
import zipfile

BINARIES = ("http-proxy-server", "http-proxy-cli", "http-proxy-admin", "proxy-tui")
BINARY_TARGETS = (
    "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
    "armv7-unknown-linux-musleabi", "s390x-unknown-linux-gnu",
    "x86_64-apple-darwin", "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
)
FFI_TARGETS = (
    "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin", "aarch64-apple-darwin",
    "aarch64-apple-ios", "x86_64-apple-ios", "aarch64-apple-ios-sim",
    "aarch64-linux-android", "armv7-linux-androideabi", "x86_64-linux-android",
    "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
)
# Android 15+ devices can run with 16 KB pages. A 64-bit library whose LOAD
# segments are aligned to less fails to load there, and Google Play rejects it.
ANDROID_16K_TARGETS = ("aarch64-linux-android", "x86_64-linux-android")
ANDROID_PAGE_SIZE = 16 * 1024


def load_alignments(elf):
    """Return the alignment of every PT_LOAD segment of a little-endian ELF64 file."""
    if elf[:6] != b"\x7fELF\x02\x01":
        raise ValueError("not a little-endian ELF64 file")
    (phoff,) = struct.unpack_from("<Q", elf, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", elf, 0x36)
    alignments = []
    for index in range(phnum):
        header = phoff + index * phentsize
        if struct.unpack_from("<I", elf, header)[0] == 1:  # PT_LOAD
            alignments.append(struct.unpack_from("<Q", elf, header + 0x30)[0])
    return alignments


def verify(directory, version, source_commit, *, check=False):
    expected = []
    for binary, targets in [(b, BINARY_TARGETS) for b in BINARIES] + [("libhttp_proxy", FFI_TARGETS)]:
        for target in targets:
            stem = f"{binary}-{version}-{target}"
            extension = ".zip" if "windows" in target else ".tar.gz"
            expected.append((stem, extension, binary, target))
    found = {p.name for p in directory.iterdir() if p.suffix == ".zip" or p.name.endswith(".tar.gz")}
    wanted = {stem + ext for stem, ext, _, _ in expected}
    if found != wanted:
        raise ValueError(f"Release assets differ: missing={sorted(wanted-found)}, unexpected={sorted(found-wanted)}")
    manifest = {"version": version, "source_commit": source_commit, "assets": []}
    for stem, extension, binary, target in expected:
        path = directory / (stem + extension)
        if binary != "libhttp_proxy":
            required = [binary + (".exe" if "windows" in target else "")]
            if "windows" in target and binary == "http-proxy-cli":
                required.append("wintun.dll")
        elif "windows" in target:
            # App proxies copy cipherrelay-app-launcher into every launcher.
            required = ["http_proxy.dll", "http_proxy.lib", "wintun.dll", "cipherrelay-app-launcher.exe", "cipherrelay-updater.exe"]
        else:
            required = ["libhttp_proxy.a"]
            if "apple-darwin" in target:
                required += ["libhttp_proxy.dylib", "http-proxy-tun-helper", "cipherrelay-app-launcher"]
            elif "apple-ios" not in target:
                required += ["libhttp_proxy.so"]
        with (zipfile.ZipFile(path) if extension == ".zip" else tarfile.open(path)) as archive:
            def read(name):
                member = f"{stem}/{name}"
                if extension == ".zip":
                    return archive.read(member)
                info = archive.getmember(member)
                if not info.isfile():
                    raise ValueError(f"{path.name}: {member} is not a regular file")
                return archive.extractfile(info).read()
            provenance = json.loads(read("build-info.json"))
            expected_info = {"version": version, "source_commit": source_commit, "target": target, "component": binary}
            if provenance != expected_info:
                raise ValueError(f"{path.name}: build provenance mismatch")
            for name in required:
                data = read(name)
                if not data:
                    raise ValueError(f"{path.name}: empty {name}")
                if name == "libhttp_proxy.so" and target in ANDROID_16K_TARGETS:
                    alignments = load_alignments(data)
                    if not alignments or min(alignments) < ANDROID_PAGE_SIZE:
                        raise ValueError(f"{path.name}: libhttp_proxy.so LOAD alignment {alignments} is below 16 KB")
                del data
        with path.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        manifest["assets"].append({"name": path.name, "size": path.stat().st_size,
                                   "sha256": digest,
                                   "target": target, "component": binary})
    reports = {
        "release-manifest.json": json.dumps(manifest, indent=2) + "\n",
        "SHA256SUMS": "".join(f"{a['sha256']}  {a['name']}\n" for a in manifest["assets"]),
    }
    for name, text in reports.items():
        path = directory / name
        if check:
            if path.read_bytes() != text.encode():
                raise ValueError(f"Published {name} differs from the verified archives")
        else:
            path.write_bytes(text.encode())
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("source_commit")
    parser.add_argument("--check", action="store_true",
                        help="compare published SHA256SUMS and release-manifest.json without modifying them")
    args = parser.parse_args()
    result = verify(args.directory, args.version, args.source_commit, check=args.check)
    print(f"Verified {len(result['assets'])} fresh native archives for {args.version} at {args.source_commit}")

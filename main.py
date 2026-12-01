#!/usr/bin/env python3
"""Read-only validator for BagIt packages (RFC 8493)."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path, PurePosixPath

HASHES = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha512": "sha512"}

def safe_member(root: Path, name: str) -> Path:
    member = PurePosixPath(name)
    if member.is_absolute() or not member.parts or any(p in ("", ".", "..") for p in member.parts) or "\\" in name:
        raise ValueError("unsafe manifest path")
    target = (root / Path(*member.parts)).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("manifest path escapes bag root") from exc
    return target

def parse_manifest(path: Path):
    entries = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"{path.name}:{line_no}: expected digest and path")
        digest, name = parts
        name = name.lstrip("*")
        if not re.fullmatch(r"[0-9a-fA-F]+", digest):
            raise ValueError(f"{path.name}:{line_no}: invalid digest")
        entries.append((digest.lower(), name))
    return entries

def validate_bag(root: Path):
    root = root.resolve()
    issues, checked, payload_listed = [], 0, set()
    if not root.is_dir():
        return {"valid": False, "checked": 0, "issues": [{"severity":"error","message":"bag path is not a directory"}]}
    bagit = root / "bagit.txt"
    if not bagit.is_file():
        issues.append({"severity":"error","message":"missing bagit.txt"})
    else:
        lines = bagit.read_text(encoding="utf-8", errors="replace").splitlines()
        if not lines or not lines[0].startswith("BagIt-Version: "):
            issues.append({"severity":"error","message":"invalid or missing BagIt-Version"})
        if len(lines) < 2 or not lines[1].startswith("Tag-File-Character-Encoding: "):
            issues.append({"severity":"error","message":"missing Tag-File-Character-Encoding"})
    manifests = sorted(root.glob("manifest-*.txt")) + sorted(root.glob("tagmanifest-*.txt"))
    if not any(p.name.startswith("manifest-") for p in manifests):
        issues.append({"severity":"error","message":"no payload manifest found"})
    for manifest in manifests:
        prefix = "tagmanifest-" if manifest.name.startswith("tagmanifest-") else "manifest-"
        algorithm = manifest.name[len(prefix):-4]
        if algorithm not in HASHES:
            issues.append({"severity":"error","message":f"unsupported digest algorithm in {manifest.name}"})
            continue
        try:
            entries = parse_manifest(manifest)
        except (OSError, UnicodeError, ValueError) as exc:
            issues.append({"severity":"error","message":str(exc)})
            continue
        for expected, name in entries:
            try:
                target = safe_member(root, name)
            except ValueError as exc:
                issues.append({"severity":"error","message":f"{manifest.name}: {name}: {exc}"})
                continue
            if not target.is_file() or target.is_symlink():
                issues.append({"severity":"error","message":f"{manifest.name}: missing regular file {name}"})
                continue
            if prefix == "manifest-" and not name.startswith("data/"):
                issues.append({"severity":"error","message":f"payload manifest entry is outside data/: {name}"})
            if prefix == "manifest-":
                payload_listed.add(name)
            digest = hashlib.new(HASHES[algorithm])
            try:
                with target.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
            except OSError as exc:
                issues.append({"severity":"error","message":f"cannot read {name}: {exc}"})
                continue
            checked += 1
            if digest.hexdigest().lower() != expected:
                issues.append({"severity":"error","message":f"checksum mismatch: {name}"})
    data_dir = root / "data"
    if data_dir.is_dir():
        for item in data_dir.rglob("*"):
            if item.is_file() and not item.is_symlink():
                rel = item.relative_to(root).as_posix()
                if rel not in payload_listed:
                    issues.append({"severity":"error","message":f"unmanifested payload file: {rel}"})
    else:
        issues.append({"severity":"error","message":"missing data/ directory"})
    return {"valid": not any(i["severity"] == "error" for i in issues), "checked": checked, "issues": issues}

def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp); (root / "data").mkdir()
        payload = b"preservation data\n"; (root / "data" / "note.txt").write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()
        (root / "bagit.txt").write_text("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n", encoding="utf-8")
        (root / "manifest-sha256.txt").write_text(f"{digest}  data/note.txt\n", encoding="utf-8")
        assert validate_bag(root)["valid"]
        (root / "manifest-sha256.txt").write_text("0" * 64 + "  data/note.txt\n", encoding="utf-8")
        assert not validate_bag(root)["valid"]
    print("BagCheck self-test: OK")

def main():
    parser = argparse.ArgumentParser(description="Verify BagIt package manifests and checksums.")
    parser.add_argument("bag", nargs="?", type=Path, help="BagIt directory")
    parser.add_argument("--json", action="store_true", help="print JSON report")
    parser.add_argument("--self-test", action="store_true", help="run built-in checks")
    args = parser.parse_args()
    if args.self_test:
        self_test(); return 0
    if not args.bag:
        parser.error("bag directory is required unless --self-test is used")
    report = validate_bag(args.bag)
    print(json.dumps(report, indent=2) if args.json else f"{'VALID' if report['valid'] else 'INVALID'} - {report['checked']} files checked, {len(report['issues'])} issue(s)")
    if not report["valid"]:
        for issue in report["issues"]:
            print(f"[{issue['severity']}] {issue['message']}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

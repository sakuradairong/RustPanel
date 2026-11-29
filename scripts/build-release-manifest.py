#!/usr/bin/env python3
"""Deterministic release inventory; optional detached Ed25519 signing (stdlib + openssl).

Use an isolated, quiescent staging directory. Signing keys live outside that directory.
Manifest and signature are the only reserved output names, never release payloads.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

MANIFEST = "release-manifest.json"
SIGNATURE = MANIFEST + ".sig"
REPO = Path(__file__).resolve().parents[1]


def forbidden(name):
    name = name.lower()
    return (name in {"conf.yaml", ".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
            or name.endswith((".key", ".p12", ".pfx", ".der"))
            or re.search(r"\.(db[0-9]*|sqlite[0-9]*)(-(wal|shm|journal))?$", name))


def safe_component(name):
    if (not name or name in {".", ".."} or any(c in name for c in "\\:\0")
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError("invalid release path")


def open_directory(path):
    path = Path(os.path.abspath(path))
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in path.parts[1:]:
            safe_component(name)
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def inventory(fd, prefix=""):
    files = []
    for name in sorted(os.listdir(fd)):
        safe_component(name)
        if forbidden(name):
            raise ValueError("sensitive file or directory in release root")
        meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISLNK(meta.st_mode):
            raise ValueError("symbolic links are forbidden")
        path = prefix + name
        if stat.S_ISDIR(meta.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                files.extend(inventory(child, path + "/"))
            finally:
                os.close(child)
            continue
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise ValueError("only regular files with one link may be packaged")
        # Read even reserved outputs to reject private-key contents before excluding them.
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(handle, "rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                raise ValueError("release input changed during scan")
            digest, size, tail = hashlib.sha256(), 0, b""
            while chunk := source.read(1024 * 1024):
                if b"PRIVATE KEY-----" in tail + chunk:
                    raise ValueError("private key material in release root")
                tail = chunk[-32:]
                size += len(chunk)
                digest.update(chunk)
            after = os.fstat(source.fileno())
            if size != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns:
                raise ValueError("release input changed during scan")
        if not prefix and name in {MANIFEST, SIGNATURE}:
            continue
        kind = ("config_example" if name.endswith(".example") else
                "frontend" if path.startswith("public/") else
                "binary" if name in {"panel", "rp", "rp-runner"} else "other")
        files.append({"path": path, "bytes": size, "sha256": digest.hexdigest(), "category": kind})
    return files


def openssl(*args):
    result = subprocess.run(["openssl", *map(str, args)], capture_output=True)
    if result.returncode:
        raise ValueError("Ed25519 signing or self-verification failed")
    return result.stdout


def write_output(fd, name, data):
    # Exclusive temporary file + rename; no following output symlinks.
    temporary = ".release-output-" + os.urandom(16).hex()
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb") as dest:
            dest.write(data)
            dest.flush()
            os.fsync(dest.fileno())
        os.rename(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--signing-key", help="external Ed25519 PEM private key; omitted for separate signing")
    args = parser.parse_args()
    schema = int(re.search(r"EXPECTED_SCHEMA_VERSION: i64 = (\d+)",
                          (REPO / "src/repository/migrations.rs").read_text())[1])
    protocol = int(re.search(r"SUPPORTED_VERSIONS: &\[u16\] = &\[(\d+)",
                            (REPO / "src/privileged/protocol.rs").read_text())[1])
    fd = open_directory(args.root)
    try:
        if args.signing_key and Path(args.signing_key).resolve().is_relative_to(Path(args.root).resolve()):
            raise ValueError("signing key must be outside release root")
        files = sorted(inventory(fd), key=lambda item: item["path"])
        if not files:
            raise ValueError("empty release root")
        manifest = {"format_version": 1, "signature_algorithm": "ed25519",
                    "expected_schema_version": schema, "runner_protocol_version": protocol, "files": files}
        data = (json.dumps(manifest, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()
        signature = None
        if args.signing_key:
            # RFC 8410 Ed25519 SubjectPublicKeyInfo, reject RSA/EC/Ed448 before signing.
            public = openssl("pkey", "-in", args.signing_key, "-pubout", "-outform", "DER")
            if len(public) != 44 or public[:12] != bytes.fromhex("302a300506032b6570032100"):
                raise ValueError("only Ed25519 signing keys are supported")
            with tempfile.TemporaryDirectory() as temp:
                source, sig = Path(temp) / "manifest", Path(temp) / "signature"
                source.write_bytes(data)
                openssl("pkeyutl", "-sign", "-rawin", "-inkey", args.signing_key, "-in", source, "-out", sig)
                signature = sig.read_bytes()
                if len(signature) != 64:
                    raise ValueError("invalid Ed25519 signature")
                openssl("pkeyutl", "-verify", "-rawin", "-inkey", args.signing_key, "-in", source, "-sigfile", sig)
        write_output(fd, MANIFEST, data)
        if signature is not None:
            write_output(fd, SIGNATURE, signature)
        else:
            # A stale signature must not appear to authenticate the new inventory.
            try:
                os.unlink(SIGNATURE, dir_fd=fd)
            except FileNotFoundError:
                pass
        os.fsync(fd)
        print(json.dumps({"status": "ok", "files": len(files), "signed": signature is not None}))
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        # Never echo filesystem paths, file content or openssl stderr/key material.
        print(json.dumps({"status": "error", "error": str(error) if isinstance(error, ValueError)
                          else "release input/output unavailable or unsafe"}), file=__import__("sys").stderr)
        raise SystemExit(1)

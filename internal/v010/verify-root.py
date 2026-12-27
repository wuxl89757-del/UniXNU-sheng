#!/usr/bin/env python3
"""Independently read back a SHNGROOT v2 image without modifying its inputs.

Requires Python 3.11+ and TREE/build/verified-root-host/verified-root.dylib.
Only the existing C provider verifies signatures; no owner private key is read.

Usage:
  python3 verify-root.py IMAGE userdata-root.json --profile PROFILE.toml \
      --tree TREE [--policies POLICIES] --output root-readback.json
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import tomllib
import uuid


HEADER_BYTES = 4096
POLICY_HEADER_BYTES = 544
MIB = 1 << 20
CHUNK = 8 * MIB
NAMES = ("OS", "SystemOS", "App")
ENTRY = struct.Struct("<32sQQII32s40s")


class VerificationError(Exception):
    """An input or its independent readback failed verification."""


class View(ctypes.Structure):
    # ABI of the existing VerifiedRoot host provider, not a Python crypto parser.
    _fields_ = [("hashes", ctypes.c_void_p), ("image_bytes", ctypes.c_uint64),
                ("block_count", ctypes.c_uint64), ("generation", ctypes.c_uint64),
                ("volume_uuid", ctypes.c_uint8 * 16), ("image_sha256", ctypes.c_uint8 * 32)]


def require(condition, message):
    if not condition:
        raise VerificationError(message)


def integer(value):
    return type(value) is int


def sha(value, label):
    require(isinstance(value, str) and len(value) == 64, f"{label}: invalid SHA-256")
    try:
        encoded = bytes.fromhex(value)
    except ValueError as error:
        raise VerificationError(f"{label}: invalid SHA-256") from error
    require(len(encoded) == 32, f"{label}: invalid SHA-256")
    return value.lower()


def read_json(path):
    with path.open("r", encoding="utf-8") as handle:
        result = json.load(handle)
    require(isinstance(result, dict), f"{path}: expected a JSON object")
    return result


def file_sha(path):
    result = hashlib.sha256()
    with path.open("rb") as handle:
        while data := handle.read(CHUNK):
            result.update(data)
    return result.hexdigest()


def parse_header(header, image_bytes):
    require(len(header) == HEADER_BYTES, "SHNGROOT header: short read")
    require(header[:8] == b"SHNGROOT", "SHNGROOT header: invalid magic")
    require(hashlib.sha256(header[:4064]).digest() == header[4064:],
            "SHNGROOT header hash mismatch")
    version, count, total = struct.unpack_from("<IIQ", header, 8)
    require(version == 2, f"SHNGROOT header: version {version}, expected 2")
    require(0 < count <= 8, f"SHNGROOT header: invalid entry count {count}")
    require(count == 6, "SHNGROOT header: expected three windows and three vroot objects")
    require(total == image_bytes, "SHNGROOT header: total differs from image length")
    entries = {}
    expected = {name: (512, 1) for name in NAMES}
    expected.update({name + ".vroot": (4096, 3) for name in NAMES})
    for index in range(count):
        raw, offset, size, block, flags, checksum, reserved = ENTRY.unpack_from(header, 24 + index * 128)
        name_bytes, terminator, tail = raw.partition(b"\0")
        require(bool(terminator) and not any(tail), f"SHNGROOT entry {index}: malformed name")
        try:
            name = name_bytes.decode("ascii")
        except UnicodeDecodeError as error:
            raise VerificationError(f"SHNGROOT entry {index}: non-ASCII name") from error
        require(name in expected and name not in entries, f"SHNGROOT entry {index}: unexpected/duplicate name {name!r}")
        require((block, flags) == expected[name], f"{name}: incorrect block_size or flags")
        require(not any(reserved), f"{name}: nonzero reserved entry bytes")
        require(offset >= MIB and offset % MIB == 0, f"{name}: offset is not 1 MiB aligned")
        require(size > 0 and offset + size <= total, f"{name}: range outside image bounds")
        entries[name] = {"name": name, "offset": offset, "size": size, "sha256": checksum.hex()}
    require(set(entries) == set(expected), "SHNGROOT header: required entries missing")
    require(not any(header[24 + count * 128:4064]), "SHNGROOT header: nonzero unused bytes")
    ordered = sorted(entries.values(), key=lambda row: row["offset"])
    for previous, current in zip(ordered, ordered[1:]):
        require(previous["offset"] + previous["size"] <= current["offset"],
                f"{previous['name']} and {current['name']}: overlapping ranges")
    return entries


def check_upstream(report, entries, image_bytes, manifest_sha):
    require(integer(report.get("image_bytes")) and report["image_bytes"] == image_bytes,
            "upstream report: image_bytes mismatch")
    expected_image_sha = sha(report.get("image_sha256"), "upstream image_sha256")
    require(sha(report.get("manifest_sha256"), "upstream manifest_sha256") == manifest_sha,
            "upstream report: manifest_sha256 mismatch")
    for kind, names in (("windows", NAMES), ("objects", tuple(name + ".vroot" for name in NAMES))):
        rows = report.get(kind)
        require(isinstance(rows, list) and len(rows) == len(names), f"upstream {kind}: entry count mismatch")
        seen = set()
        for row in rows:
            require(isinstance(row, dict), f"upstream {kind}: malformed entry")
            name = row.get("name")
            require(isinstance(name, str) and name in names and name not in seen,
                    f"upstream {kind}: unexpected or duplicate name")
            seen.add(name)
            for field in ("offset", "size"):
                require(integer(row.get(field)) and row[field] == entries[name][field],
                        f"upstream {name}: {field} mismatch")
            require(sha(row.get("sha256"), f"upstream {name} sha256") == entries[name]["sha256"],
                    f"upstream {name}: sha256 mismatch")
    return expected_image_sha


def policy(tree, policies, name, window, obj, root, library):
    directory = tree / "build" / ("verified-root-" + name)
    paths = {entry: directory / entry for entry in
             ("manifest.bin", "hashes.bin", "trusted-key.bin", "verification.json")}
    published = policies / name
    paths["manifest.header.bin"] = published / "manifest.header.bin"
    paths["copied-trusted-key.bin"] = published / "trusted-key.bin"
    paths["copied-verification.json"] = published / "verification.json"
    record = read_json(paths["verification.json"])
    prefix = name.lower()
    image_digest = sha(root.get(prefix + "_image_sha256"), f"profile {name} image_sha256")
    require(image_digest == window["sha256"], f"{name}: profile image SHA-256 differs from SHNGROOT")
    try:
        identity = uuid.UUID(root[prefix + "_volume_uuid"])
    except (KeyError, ValueError, TypeError, AttributeError) as error:
        raise VerificationError(f"{name}: invalid or missing profile volume UUID") from error
    blocks = (window["size"] + 4095) // 4096
    require(integer(record.get("blocks_verified")) and record["blocks_verified"] == blocks and
            integer(record.get("image_bytes")) and record["image_bytes"] == window["size"] and
            record.get("real_c_signature_and_block_verification") is True and
            record.get("original_image_modified") is False,
            f"{name}: verification record size, block count or verification flags mismatch")
    require(sha(record.get("image_sha256"), f"{name} record image_sha256") == image_digest,
            f"{name}: verification record image SHA-256 mismatch")
    require(record.get("volume_uuid") == str(identity).upper(),
            f"{name}: verification record/profile volume UUID mismatch")
    generation = record.get("generation")
    require(integer(generation) and 0 < generation < 2**64,
            f"{name}: invalid verification record generation")
    table_bytes = 32 * blocks
    require(obj["size"] == table_bytes, f"{name}: vroot object size differs from block count")
    require(paths["hashes.bin"].stat().st_size == table_bytes,
            f"{name}: hash table file size mismatch")
    require(paths["manifest.bin"].stat().st_size == POLICY_HEADER_BYTES + table_bytes,
            f"{name}: full manifest size mismatch")
    require(paths["trusted-key.bin"].stat().st_size == 395, f"{name}: trusted key anchor length mismatch")
    anchor = paths["trusted-key.bin"].read_bytes()
    require(paths["copied-trusted-key.bin"].read_bytes() == anchor,
            f"{name}: copied trusted-key.bin mismatch with build work")
    require(paths["copied-verification.json"].read_bytes() == paths["verification.json"].read_bytes(),
            f"{name}: copied verification.json mismatch with build work")
    anchor_sha = hashlib.sha256(anchor).hexdigest()
    require(sha(record.get("trusted_key_sha256"), f"{name} record trusted_key_sha256") == anchor_sha,
            f"{name}: trusted key anchor SHA-256/record mismatch")
    envelope = paths["manifest.bin"].read_bytes()
    header = paths["manifest.header.bin"].read_bytes()
    require(len(header) == POLICY_HEADER_BYTES and header == envelope[:POLICY_HEADER_BYTES],
            f"{name}: manifest.header.bin differs from manifest.bin header")
    require(header[56:88].hex() == image_digest, f"{name}: policy header image SHA-256 mismatch")
    table_sha = hashlib.sha256(memoryview(envelope)[POLICY_HEADER_BYTES:]).hexdigest()
    require(file_sha(paths["hashes.bin"]) == table_sha == obj["sha256"],
            f"{name}: hash table differs between hashes.bin, full manifest and vroot object")
    encoded = ctypes.create_string_buffer(envelope, len(envelope))
    trusted = ctypes.create_string_buffer(anchor, len(anchor))
    view = View()
    library.vr_host_open.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                    ctypes.c_uint64, ctypes.POINTER(View)]
    library.vr_host_open.restype = ctypes.c_int
    status = library.vr_host_open(encoded, len(envelope), trusted, generation, ctypes.byref(view))
    require(status == 0 and bytes(view.volume_uuid) == identity.bytes and
            bytes(view.image_sha256).hex() == image_digest and view.image_bytes == window["size"] and
            view.block_count == blocks and view.generation == generation,
            f"{name}: native signature/hash-table authentication failed (status {status})")
    return {"anchor": anchor, "anchor_sha256": anchor_sha, "table_sha256": table_sha,
            "blocks": blocks, "paths": paths,
            "manifest_sha256": hashlib.sha256(envelope).hexdigest(),
            "manifest_header_sha256": hashlib.sha256(header).hexdigest(),
            "verification_record_sha256": file_sha(paths["verification.json"])}


def read_window(image, entry, verified_policy):
    name = entry["name"]
    image.seek(entry["offset"])
    digest, table_digest = hashlib.sha256(), hashlib.sha256()
    remaining, block_index = entry["size"], 0
    with verified_policy["paths"]["hashes.bin"].open("rb") as table:
        while remaining:
            wanted = min(CHUNK, remaining)
            data = image.read(wanted)
            require(len(data) == wanted, f"{name}: short window read")
            digest.update(data)
            count = (len(data) + 4095) // 4096
            expected = table.read(count * 32)
            require(len(expected) == count * 32, f"{name}: short block hash table read")
            table_digest.update(expected)
            view = memoryview(data)
            for index in range(count):
                actual = hashlib.sha256(view[index * 4096:(index + 1) * 4096]).digest()
                require(actual == expected[index * 32:(index + 1) * 32],
                        f"{name}: block {block_index + index} hash mismatch")
            block_index += count
            remaining -= wanted
        require(not table.read(1), f"{name}: trailing block hash table bytes")
    require(table_digest.hexdigest() == verified_policy["table_sha256"],
            f"{name}: hash table changed during readback")
    require(block_index == verified_policy["blocks"], f"{name}: verified block count mismatch")
    require(digest.hexdigest() == entry["sha256"], f"{name}: window SHA-256 mismatch")


def read_range_sha(image, offset, size, label):
    image.seek(offset)
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        wanted = min(CHUNK, remaining)
        data = image.read(wanted)
        require(len(data) == wanted, f"{label}: short read")
        digest.update(data)
        remaining -= wanted
    return digest.hexdigest()


def identity(stat):
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def verify(image_path, report_path, profile_path, tree, library=None, policies=None):
    """Return evidence only after every readback and native verification passes."""
    image_path, report_path, profile_path, tree = map(lambda path: Path(path).resolve(),
                                                    (image_path, report_path, profile_path, tree))
    policies_path = (tree.parent / "policies" if policies is None else Path(policies)).resolve()
    report = read_json(report_path)
    with profile_path.open("rb") as handle:
        profile = tomllib.load(handle)
    root = profile.get("root")
    require(isinstance(root, dict), "profile: missing [root]")
    native_path = tree / "build/verified-root-host/verified-root.dylib"
    with image_path.open("rb") as image:
        before = os.fstat(image.fileno())
        header = image.read(HEADER_BYTES)
        entries = parse_header(header, before.st_size)
        manifest_sha = hashlib.sha256(header).hexdigest()
        expected_image_sha = check_upstream(report, entries, before.st_size, manifest_sha)
        if library is None:
            try:
                library = ctypes.CDLL(str(native_path))
            except OSError as error:
                raise VerificationError(f"C verifier could not be loaded: {native_path}: {error}") from error
        policies = {}
        anchors = set()
        for name in NAMES:
            policies[name] = policy(tree, policies_path, name, entries[name], entries[name + ".vroot"], root, library)
            anchors.add(policies[name]["anchor"])
        require(len(anchors) == 1, "root windows do not share the same trusted key anchor")
        windows, objects = [], []
        for name in NAMES:
            current = policies[name]
            read_window(image, entries[name], current)
            windows.append({**entries[name], "blocks_verified": current["blocks"],
                            "hash_table_sha256": current["table_sha256"],
                            "manifest_sha256": current["manifest_sha256"],
                            "manifest_header_sha256": current["manifest_header_sha256"],
                            "verification_record_sha256": current["verification_record_sha256"],
                            "policy_paths": {key: str(value) for key, value in current["paths"].items()},
                            "native_signature_and_hash_table_verified": True,
                            "window_block_hashes_verified": True})
            obj = entries[name + ".vroot"]
            require(read_range_sha(image, obj["offset"], obj["size"], obj["name"]) == obj["sha256"],
                    f"{obj['name']}: object SHA-256 mismatch")
            objects.append(dict(obj))
        image_sha = read_range_sha(image, 0, before.st_size, "complete image")
        require(image_sha == expected_image_sha, "complete image SHA-256 differs from upstream report")
        require(identity(before) == identity(os.fstat(image.fileno())) == identity(image_path.stat()),
                "image identity/size/modification time changed during verification")
    return {"schema_version": 1, "verification": "passed", "image_path": str(image_path),
            "upstream_report_path": str(report_path), "profile_path": str(profile_path),
            "tree_path": str(tree), "policies_path": str(policies_path), "c_verifier_path": str(native_path),
            "image_bytes": before.st_size, "image_sha256": image_sha, "manifest_sha256": manifest_sha,
            "trusted_key_sha256": policies[NAMES[0]]["anchor_sha256"],
            "windows": windows, "objects": objects, "header_hash_verified": True,
            "full_image_hash_verified": True, "original_image_modified": False,
            "hardware_boot_tested": False}


def protect_output(output, image, report, profile, tree, policies):
    protected = [image, report, profile, tree / "build/verified-root-host/verified-root.dylib"]
    for name in NAMES:
        directory = tree / "build" / ("verified-root-" + name)
        protected.extend(directory / entry for entry in
                         ("manifest.bin", "hashes.bin", "trusted-key.bin", "verification.json"))
        protected.extend(policies / name / entry for entry in
                         ("manifest.header.bin", "trusted-key.bin", "verification.json"))
    for path in protected:
        require(output != path.resolve() and not (output.exists() and path.exists() and output.samefile(path)),
                f"output must not overwrite verification input: {path}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("image_path", type=Path)
    parser.add_argument("report_path", type=Path)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--tree", type=Path, required=True)
    parser.add_argument("--policies", type=Path, help="published policy directory (default: TREE.parent/policies)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    temporary = None
    try:
        image, report, profile, tree, output = map(lambda path: path.resolve(),
                                                 (args.image_path, args.report_path, args.profile, args.tree, args.output))
        policies = (tree.parent / "policies" if args.policies is None else args.policies).resolve()
        protect_output(output, image, report, profile, tree, policies)
        result = verify(image, report, profile, tree, policies=policies)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent,
                                         prefix="." + output.name + ".", suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(result, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, output)
        temporary = None
        print(f"Verified readback: {output}")
        return 0
    except (VerificationError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"root readback verification failed: {error}", file=sys.stderr)
        return 1
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())

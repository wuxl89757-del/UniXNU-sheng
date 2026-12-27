"""Small stdlib tests; only the unavailable macOS C library is substituted."""
import contextlib
import ctypes
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock
import uuid


HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "verify-root.py"
NAMES = ("OS", "SystemOS", "App")
MIB = 1024 * 1024
KEY = b"VROOTKEY" + b"\x80" + bytes(382) + b"\x01\x01\x00\x01"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class NativeOpen:
    """Model vr_host_open's authenticated view and rejection status, not crypto."""
    argtypes = None
    restype = None

    def __init__(self, fixtures, status=0):
        self.fixtures = fixtures
        self.status = status

    def __call__(self, envelope, length, anchor, generation, output):
        data = ctypes.string_at(envelope, length)
        row = self.fixtures.get(digest(data))
        if self.status or row is None or ctypes.string_at(anchor, 395) != KEY:
            return self.status or 5
        view = output._obj
        view.image_bytes = row["image_bytes"]
        view.block_count = row["blocks_verified"]
        view.generation = row["generation"]
        view.volume_uuid[:] = uuid.UUID(row["volume_uuid"]).bytes
        view.image_sha256[:] = bytes.fromhex(row["image_sha256"])
        return 0


class Fixture:
    """A sparse 6 MiB layout carrying less than 16 KiB of source data."""
    def __init__(self, root):
        self.root = root
        self.image = root / "root.img"
        self.report = root / "userdata-root.json"
        self.profile = root / "profile.toml"
        self.tree = root / "tree"
        self.policies = root / "policies"
        self.output = root / "verified.json"
        self.rows = []
        self.native = {}
        pins = []
        key = KEY
        cursor = MIB
        with self.image.open("wb") as image:
            for index, name in enumerate(NAMES):
                # The last partial block must be hashed without zero padding.
                data = bytes([65 + index]) * (4096 if index != 2 else 177)
                table = hashlib.sha256(data).digest()
                image.seek(cursor)
                image.write(data)
                self.rows.append([name, cursor, len(data), 512, 1, bytes.fromhex(digest(data))])
                cursor += MIB
                directory = self.tree / "build" / ("verified-root-" + name)
                directory.mkdir(parents=True)
                published = self.policies / name
                published.mkdir(parents=True)
                identity = str(uuid.UUID(int=index + 1)).upper()
                # The fixed kit's real metadata layout; only the signature is fake.
                metadata = struct.pack("<8s4I2Q16s32s32s32sQ", b"VROOT01\0", 1, 160, 4096, 0,
                                       len(data), 1, uuid.UUID(identity).bytes,
                                       hashlib.sha256(data).digest(), hashlib.sha256(table).digest(),
                                       hashlib.sha256(key).digest(), 1)
                header = metadata + bytes(384)
                envelope = header + table
                record = {
                    "real_c_signature_and_block_verification": True,
                    "original_image_modified": False,
                    "image_bytes": len(data),
                    "image_sha256": digest(data),
                    "volume_uuid": identity,
                    "blocks_verified": 1,
                    "generation": 1,
                    "trusted_key_sha256": digest(key),
                }
                (directory / "hashes.bin").write_bytes(table)
                (directory / "manifest.bin").write_bytes(envelope)
                (published / "manifest.header.bin").write_bytes(header)
                (directory / "trusted-key.bin").write_bytes(key)
                (directory / "verification.json").write_text(json.dumps(record), encoding="utf-8")
                (published / "trusted-key.bin").write_bytes(key)
                (published / "verification.json").write_bytes((directory / "verification.json").read_bytes())
                self.native[digest(envelope)] = record
                pins += [f'{name.lower()}_image_sha256 = "{digest(data)}"',
                         f'{name.lower()}_volume_uuid = "{identity}"']
            for name in NAMES:
                table = (self.tree / "build" / ("verified-root-" + name) / "hashes.bin").read_bytes()
                image.seek(cursor)
                image.write(table)
                self.rows.append([name + ".vroot", cursor, len(table), 4096, 3,
                                  hashlib.sha256(table).digest()])
                cursor += MIB
            image.truncate(self.rows[-1][1] + self.rows[-1][2])
        self.profile.write_text("[root]\n" + "\n".join(pins) + "\n", encoding="utf-8")
        self.refresh_header_and_report()

    def refresh_header_and_report(self):
        header = bytearray(4096)
        header[:8] = b"SHNGROOT"
        struct.pack_into("<IIQ", header, 8, 2, len(self.rows), self.image.stat().st_size)
        for index, row in enumerate(self.rows):
            name, offset, size, block, flags, checksum = row
            struct.pack_into("<32sQQII32s40s", header, 24 + index * 128,
                             name.encode(), offset, size, block, flags, checksum, bytes(40))
        header[4064:] = hashlib.sha256(header[:4064]).digest()
        with self.image.open("r+b") as image:
            image.write(header)
        report = {"image_bytes": self.image.stat().st_size,
                  "image_sha256": digest(self.image.read_bytes()),
                  "manifest_sha256": digest(header)}
        for kind, rows in (("windows", self.rows[:3]), ("objects", self.rows[3:])):
            report[kind] = [{"name": r[0], "offset": r[1], "size": r[2], "sha256": r[5].hex()}
                            for r in rows]
        self.report.write_text(json.dumps(report), encoding="utf-8")

    def library(self, status=0):
        return type("Library", (), {"vr_host_open": NativeOpen(self.native, status)})()


class VerifyRootTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SCRIPT.is_file():
            spec = importlib.util.spec_from_file_location("verify_root", SCRIPT)
            cls.module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.module)
        else:
            cls.module = None

    def setUp(self):
        self.assertIsNotNone(self.module, "verify-root.py must implement the read-only verifier")
        self.temp = tempfile.TemporaryDirectory(prefix="root-test-", dir=HERE)
        self.addCleanup(self.temp.cleanup)
        self.fixture = Fixture(Path(self.temp.name))

    def verify(self, status=0):
        f = self.fixture
        return self.module.verify(f.image, f.report, f.profile, f.tree, library=f.library(status))

    def test_valid_image_is_read_back_without_modification(self):
        before = self.fixture.image.read_bytes()
        result = self.verify()
        self.assertEqual(result["verification"], "passed")
        self.assertIs(result["hardware_boot_tested"], False)
        self.assertIs(result["original_image_modified"], False)
        self.assertEqual(result["image_sha256"], digest(before))
        self.assertEqual([row["blocks_verified"] for row in result["windows"]], [1, 1, 1])
        self.assertEqual(self.fixture.image.read_bytes(), before)

    def test_build_work_does_not_require_manifest_header(self):
        for name in NAMES:
            self.assertFalse((self.fixture.tree / "build" / ("verified-root-" + name) /
                              "manifest.header.bin").exists())
        result = self.verify()
        header = result["windows"][0]["policy_paths"]["manifest.header.bin"]
        self.assertEqual(Path(header), self.fixture.policies / "OS/manifest.header.bin")

    def test_published_evidence_must_match_build_work(self):
        for filename in ("trusted-key.bin", "verification.json"):
            with self.subTest(filename=filename):
                path = self.fixture.policies / "OS" / filename
                original = path.read_bytes()
                path.write_bytes(b"incorrect copied evidence")
                try:
                    with self.assertRaisesRegex(self.module.VerificationError, "copied.*mismatch"):
                        self.verify()
                finally:
                    path.write_bytes(original)

    def test_bad_header_hash_is_rejected(self):
        with self.fixture.image.open("r+b") as image:
            image.seek(4064)
            image.write(b"X")
        with self.assertRaisesRegex(self.module.VerificationError, "header.*hash"):
            self.verify()

    def test_overlapping_ranges_are_rejected_even_with_valid_header_hash(self):
        self.fixture.rows[1][1] = MIB
        self.fixture.refresh_header_and_report()
        with self.assertRaisesRegex(self.module.VerificationError, "overlap"):
            self.verify()

    def test_out_of_bounds_range_is_rejected(self):
        self.fixture.rows[0][2] = self.fixture.image.stat().st_size
        self.fixture.refresh_header_and_report()
        with self.assertRaisesRegex(self.module.VerificationError, "outside|bounds"):
            self.verify()

    def test_hash_table_disagreement_is_rejected(self):
        table = self.fixture.tree / "build/verified-root-OS/hashes.bin"
        table.write_bytes(b"X" * 32)
        with self.assertRaisesRegex(self.module.VerificationError, "hash table"):
            self.verify()

    def test_corrupt_window_block_is_rejected(self):
        with self.fixture.image.open("r+b") as image:
            image.seek(MIB)
            image.write(b"Z")
        with self.assertRaisesRegex(self.module.VerificationError, "block.*hash|block.*digest"):
            self.verify()

    def test_c_signature_rejection_cannot_be_overridden_by_record(self):
        with self.assertRaisesRegex(self.module.VerificationError, "native.*authentication|C.*verification"):
            self.verify(status=7)

    def test_unverified_policy_record_is_rejected(self):
        path = self.fixture.tree / "build/verified-root-OS/verification.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["real_c_signature_and_block_verification"] = False
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(self.module.VerificationError, "record"):
            self.verify()

    def test_cli_writes_report_and_refuses_to_overwrite_image(self):
        f = self.fixture
        custom = f.root / "published-policies"
        f.policies.rename(custom)
        args = [str(f.image), str(f.report), "--profile", str(f.profile), "--tree", str(f.tree),
                "--policies", str(custom)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(self.module.ctypes, "CDLL", return_value=f.library()), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(self.module.main(args + ["--output", str(f.output)]), 0)
            self.assertEqual(json.loads(f.output.read_text())["verification"], "passed")
            before = f.image.read_bytes()
            self.assertNotEqual(self.module.main(args + ["--output", str(f.image)]), 0)
            self.assertEqual(f.image.read_bytes(), before)
        self.assertIn("output must not overwrite verification input", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

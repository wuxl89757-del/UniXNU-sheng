import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


class SupportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = HERE / 'ci_support.py'
        cls.support = None
        if source.exists():
            spec = importlib.util.spec_from_file_location('ci_support', source)
            cls.support = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.support)

    def setUp(self):
        self.assertIsNotNone(self.support, 'CI support implementation is required')
        self.temp = tempfile.TemporaryDirectory(dir=HERE, prefix='ci-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_toml_overlay_keeps_uuids_and_handles_inline_tables(self):
        data = {'root': {'os_volume_uuid': 'ORIGINAL'}, 'userdata': {'windows': [{'name': 'OS', 'optional': False}]}}
        self.assertEqual(tomllib.loads(self.support.toml_text(data)), data)

    def test_child_environment_removes_password_and_scopes_git_trust(self):
        env = self.support.child_environment(self.root, {'PATH': 'tools', 'UNIXNU_LAB_PASSWORD': 'private-test-value',
                                                        'SHENG_VENDOR_SOURCE': 'old-host:/vendor'})
        self.assertNotIn('UNIXNU_LAB_PASSWORD', env)
        self.assertNotIn('SHENG_VENDOR_SOURCE', env)
        self.assertEqual(env['GIT_CONFIG_VALUE_0'], str(self.root))
        self.assertEqual(env['GIT_CONFIG_VALUE_1'], str(self.root / '*'))
        self.assertNotEqual(env['GIT_CONFIG_VALUE_1'], '*')

    def test_storage_layout_fits_exact_capacity(self):
        layout = self.support.storage_layout(17603493888)
        self.assertEqual(layout['macos']['data_logical_bytes'], 749467791360)
        self.assertEqual(layout['macos']['remaining_alignment_bytes'], 0)
        self.assertEqual(layout['macos']['partition_bytes'], 768172097536)
        with self.assertRaisesRegex(ValueError, 'fit'):
            self.support.storage_layout(17603493888 + 4096)

    def test_runtime_input_must_match_record_and_stay_in_workspace(self):
        seed = self.root / 'data.dbr'
        seed.write_bytes(b'fresh installation')
        record = {'inputs': {'data_ramdisk': {'path': str(seed), 'sha256': hashlib.sha256(seed.read_bytes()).hexdigest()}}}
        self.assertEqual(self.support.runtime_seed(record, self.root), seed)
        seed.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'hash'):
            self.support.runtime_seed(record, self.root)
        record['inputs']['data_ramdisk']['path'] = str(self.root.parent / 'outside.dbr')
        with self.assertRaisesRegex(ValueError, 'workspace'):
            self.support.runtime_seed(record, self.root)

    def test_patch_is_applied_once_and_unknown_content_is_rejected(self):
        repo = self.root / 'repo'; repo.mkdir()
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        source = repo / 'target.txt'; source.write_text('before\n')
        patch = self.root / 'change.patch'
        patch.write_text('diff --git a/target.txt b/target.txt\n--- a/target.txt\n+++ b/target.txt\n@@ -1 +1 @@\n-before\n+after\n')
        self.support.apply_once(repo, patch, self.support.child_environment(self.root))
        self.support.apply_once(repo, patch, self.support.child_environment(self.root))
        self.assertEqual(source.read_text(), 'after\n')
        source.write_text('unexpected\n')
        with self.assertRaisesRegex(ValueError, 'patch'):
            self.support.apply_once(repo, patch, self.support.child_environment(self.root))

    def test_release_hash_gate_writes_ready_last_and_detects_tampering(self):
        artifact = self.root / 'kernel.macho'; artifact.write_bytes(b'kernel')
        self.support.seal_release(self.root, {'internal_build_version': 'V0.1.0'})
        release = json.loads((self.root / 'release.json').read_text())
        self.assertIs(release['ready'], True)
        flag = json.loads((self.root / 'BUILD-VERIFIED.json').read_text())
        self.assertEqual(flag['internal_build_version'], 'V0.1.0')
        self.assertIs(flag['all_checks_passed'], True)
        self.assertFalse((self.root / 'READY').exists())
        self.support.verify_sums(self.root)
        artifact.write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'checksum'):
            self.support.verify_sums(self.root)

    def test_raw_export_entrypoint_uses_upstream_size_and_chunks(self):
        sys.path.insert(0, str(HERE))
        self.addCleanup(sys.path.remove, str(HERE))
        spec = importlib.util.spec_from_file_location('ci_build', HERE / 'ci-build.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        self.assertTrue(hasattr(module, 'main'), 'export-raw needs a callable argument dispatcher')
        destination = self.root / 'OS.raw'
        upstream = types.ModuleType('unixnu.userdata')
        upstream.image_size = lambda path: 7
        upstream.disk_blocks = lambda path, size: (part for part in (b'raw', b'data'))
        with mock.patch.dict(sys.modules, {'unixnu.userdata': upstream}), \
                mock.patch.dict('os.environ', {'UNIXNU_ROOT': str(self.root)}):
            module.main(['export-raw', str(self.root / 'source.dmg'), str(destination),
                         hashlib.sha256(b'rawdata').hexdigest()])
        self.assertEqual(destination.read_bytes(), b'rawdata')

    def test_verified_raw_is_moved_and_only_own_temporary_sources_are_removed(self):
        cache = self.root / 'cache'; cache.mkdir()
        raw = self.root / 'export.raw'; raw.write_bytes(b'verified raw')
        plain, archive = cache / 'official.dmg', cache / 'official.dmg.aea'
        record = cache / 'official.dmg.aea.json'
        for path in (plain, archive, record):
            path.write_bytes(b'official source evidence')
        target = cache / 'OS.raw.dmg'
        self.support.install_raw_cache(raw, target, [plain, archive])
        self.assertEqual(target.read_bytes(), b'verified raw')
        self.assertFalse(raw.exists())
        self.assertFalse(plain.exists())
        self.assertFalse(archive.exists())
        self.assertTrue(record.exists())

    def test_large_artifact_move_preserves_hash_without_second_copy(self):
        source, target = self.root / 'root.img', self.root / 'release/root.img'
        source.write_bytes(b'verified image')
        self.support.move_checked(source, target)
        self.assertFalse(source.exists())
        self.assertEqual(target.read_bytes(), b'verified image')

    def test_memory_evidence_reads_real_stamp_and_rejects_caps(self):
        stamp = self.root / '.unixnu-defines.json'
        stamp.write_text('{"SHENG_RAM_GB":"16","FD_SIZE":"0x1234"}')
        evidence = self.support.memory_evidence(stamp, 'CONFIG_MAX_CPUS=8\n', '-v window-auto=1')
        self.assertEqual(evidence['sku_gib'], 16)
        self.assertIs(evidence['hw_memsize_overridden'], False)
        for config, arguments in [('CONFIG_MAX_CPUS=4', '-v'), ('', 'window-auto=0'),
                                  ('', 'maxmem=8G'), ('', 'hw.memsize=17179869184')]:
            with self.subTest(config=config, arguments=arguments), self.assertRaises(ValueError):
                self.support.memory_evidence(stamp, config, arguments)
        stamp.write_text('{"SHENG_RAM_GB":"8"}')
        with self.assertRaisesRegex(ValueError, '16'):
            self.support.memory_evidence(stamp, '', '-v')

    def test_private_failure_diagnostic_keeps_safe_context_without_secret_records(self):
        credentials = b'{"name":"User","password":"private-test-value"}'
        diagnostic = self.support.private_diagnostic(b'hdiutil: attach failed - Resource busy\n', credentials)
        self.assertIn('Resource busy', diagnostic)
        for message in (b'error: private-test-value invalid\n',
                        b'error: ShadowHashData secret-bytes\n',
                        b'error: -----BEGIN PRIVATE KEY----- secret-bytes\n'):
            diagnostic = self.support.private_diagnostic(message, credentials)
            self.assertNotIn('private-test-value', diagnostic)
            self.assertNotIn('secret-bytes', diagnostic)
            self.assertNotIn('PRIVATE KEY', diagnostic)

    def test_device_delta_allows_only_internal_files_and_selected_workflow(self):
        self.support.validate_device_delta(['internal/v010/ci-build.sh', '.github/workflows/internal-v010.yml'])
        for path in ('board.toml', 'package/SourceStorage.cpp', '.github/workflows/other.yml'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'device source'):
                self.support.validate_device_delta(['internal/v010/README.md', path])


if __name__ == '__main__':
    unittest.main()

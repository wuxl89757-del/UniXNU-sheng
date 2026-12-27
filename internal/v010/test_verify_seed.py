import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


class VerifySeedTests(unittest.TestCase):
    def setUp(self):
        source = HERE / 'verify-seed.py'
        self.assertTrue(source.is_file(), 'seed verifier is missing')
        spec = importlib.util.spec_from_file_location('verify_seed', source)
        self.verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.verifier)
        self.temp = tempfile.TemporaryDirectory(prefix='test-verify-', dir=HERE)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def fixture(self, root, extra_user=False):
        salt = bytes(range(32))
        entropy = hashlib.pbkdf2_hmac('sha512', b'test-only-input', salt, 50000, 128)
        def write(relative, data):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(plistlib.dumps(data))
        directory = 'private/var/db/dslocal/nodes/Default/'
        write(directory + 'users/User.plist', {
            'name': ['User'], 'uid': ['501'], 'home': ['/Users/User'], 'realname': ['User'],
            'generateduid': ['fixed-test-guid'], 'ShadowHashData': [plistlib.dumps({
                'SALTED-SHA512-PBKDF2': {'salt': salt, 'iterations': 50000, 'entropy': entropy}})]})
        write(directory + 'groups/admin.plist', {'users': ['User'], 'groupmembers': ['fixed-test-guid']})
        if extra_user:
            write(directory + 'users/Other.plist', {'name': ['Other'], 'uid': ['502']})
        preferences = {'AppleLanguages': ['zh-Hans'], 'AppleLocale': 'zh_CN'}
        write('Library/Preferences/.GlobalPreferences.plist', preferences)
        write('Users/User/Library/Preferences/.GlobalPreferences.plist', preferences)
        write('Library/Preferences/com.apple.timezone.auto.plist', {'Active': False})
        write('Library/Preferences/org.unixnu.build.plist', {
            'InternalBuildVersion': 'V0.1.0', 'Device': 'sheng', 'User': 'User'})
        localtime = root / 'private/etc/localtime'
        localtime.parent.mkdir(parents=True)
        if os.name == 'nt':
            localtime.touch()
        else:
            localtime.symlink_to('/var/db/timezone/zoneinfo/Asia/Shanghai')

    def link_context(self):
        if os.name == 'nt':
            return mock.patch.object(self.verifier.os, 'readlink', return_value='/var/db/timezone/zoneinfo/Asia/Shanghai')
        import contextlib
        return contextlib.nullcontext()

    def test_sparse_expansion_uses_logical_size_and_extents(self):
        raw = self.base / 'data.raw'
        packed = types.SimpleNamespace(regions=lambda blob: (32 * 1024**2, [(4096, b'X' * 4096)]))
        logical = self.verifier.expand_sparse(b'fixture', raw, packed)
        self.assertEqual(logical, 32 * 1024**2)
        self.assertEqual(raw.stat().st_size, logical)
        with raw.open('rb') as source:
            self.assertEqual(source.read(8192), bytes(4096) + b'X' * 4096)
            source.seek(logical - 1)
            self.assertEqual(source.read(), b'\0')

    def test_checks_real_pbkdf2_and_only_reports_a_boolean(self):
        self.fixture(self.base)
        with self.link_context():
            checks, account = self.verifier.check_contents(self.base, {'name': 'User', 'password': 'test-only-input'})
        self.assertTrue(all(checks.values()), checks)
        self.assertEqual(checks['password_matches'], True)
        encoded = json.dumps({'checks': checks, 'account': account})
        self.assertNotIn('test-only-input', encoded)
        self.assertNotIn('entropy', encoded)
        self.assertNotIn('salt', encoded)

    def test_wrong_password_and_extra_user_fail_distinct_checks(self):
        self.fixture(self.base, extra_user=True)
        with self.link_context():
            checks, _ = self.verifier.check_contents(self.base, {'name': 'User', 'password': 'wrong-input'})
        self.assertFalse(checks['password_matches'])
        self.assertFalse(checks['only_expected_human_account'])

    def test_unverified_account_strings_are_never_reported(self):
        self.fixture(self.base)
        path = self.base / 'private/var/db/dslocal/nodes/Default/users/User.plist'
        record = plistlib.loads(path.read_bytes())
        record['realname'] = ['test-only-input']
        path.write_bytes(plistlib.dumps(record))
        with self.link_context():
            checks, account = self.verifier.check_contents(self.base, {'name': 'User', 'password': 'test-only-input'})
        self.assertFalse(checks['account_realname'])
        self.assertNotIn('test-only-input', json.dumps({'checks': checks, 'account': account}))

    def test_unknown_successful_attachment_retains_temp_instead_of_recursive_delete(self):
        (self.base / 'work').mkdir()
        seed = self.base / 'data.dbr'
        seed.write_bytes(b'fixture')
        packed = types.SimpleNamespace(regions=lambda blob: (4096, [(0, b'X' * 4096)]))
        attached = types.SimpleNamespace(stdout=b'invalid-plist', returncode=0)
        with mock.patch.object(self.verifier.subprocess, 'run', return_value=attached):
            with self.assertRaises(Exception):
                self.verifier.verify(seed, {'name': 'User', 'password': 'test-only-input'}, self.base, packed)
        report = json.loads((self.base / 'logs/seed-verification.json').read_text())
        self.assertFalse(report['cleanup_complete'])
        self.assertEqual(len(list((self.base / 'work').iterdir())), 1)

    def test_detaches_only_own_device_and_removes_temp_after_failure(self):
        work = self.base / 'work'
        work.mkdir()
        seed = self.base / 'data.dbr'
        seed.write_bytes(b'packed-fixture')
        detached = []
        def command(argv, **kwargs):
            if argv[:2] == ['hdiutil', 'attach']:
                point = Path(argv[argv.index('-mountpoint') + 1])
                stdout = plistlib.dumps({'system-entities': [
                    {'dev-entry': '/dev/disk701', 'content-hint': 'Apple_APFS'},
                    {'dev-entry': '/dev/disk702', 'content-hint': 'EF57347C-0000-11AA-AA11-00306543ECAC'},
                    {'dev-entry': '/dev/disk702s1', 'mount-point': str(point)}]})
            elif argv[:2] == ['hdiutil', 'detach']:
                detached.append(argv[2])
                stdout = b''
            else:
                raise AssertionError(argv)
            return types.SimpleNamespace(stdout=stdout, returncode=0)
        packed = types.SimpleNamespace(regions=lambda blob: (4096, [(0, b'X' * 4096)]))
        with mock.patch.object(self.verifier.subprocess, 'run', side_effect=command), \
             mock.patch.object(self.verifier, 'check_contents', side_effect=self.verifier.VerificationError('account record missing')):
            with self.assertRaisesRegex(ValueError, 'account record missing'):
                self.verifier.verify(seed, {'name': 'User', 'password': 'test-only-input'}, self.base, packed)
        self.assertEqual(detached, ['/dev/disk701'])
        self.assertEqual(list(work.iterdir()), [])
        report = json.loads((self.base / 'logs/seed-verification.json').read_text())
        self.assertFalse(report['ok'])
        self.assertNotIn('test-only-input', json.dumps(report))

    def test_rejects_logical_size_different_from_explicit_expected_bytes(self):
        (self.base / 'work').mkdir()
        seed = self.base / 'data.dbr'
        seed.write_bytes(b'fixture')
        packed = types.SimpleNamespace(regions=lambda blob: (4096, [(0, b'X' * 4096)]))
        def command(argv, **kwargs):
            if argv[:2] == ['hdiutil', 'attach']:
                point = argv[argv.index('-mountpoint') + 1]
                value = {'system-entities': [
                    {'dev-entry': '/dev/disk701', 'content-hint': 'Apple_APFS'},
                    {'dev-entry': '/dev/disk702s1', 'mount-point': point}]}
            elif argv[:2] == ['diskutil', 'info']:
                value = {'VolumeName': 'Data', 'VolumeUUID': '79157BD4-6A8C-45D6-A0EB-11FEA89BDE46', 'ReadOnlyVolume': True}
            elif argv[:2] == ['hdiutil', 'detach']:
                value = {}
            else:
                raise AssertionError(argv)
            return types.SimpleNamespace(stdout=plistlib.dumps(value), returncode=0)
        with mock.patch.object(self.verifier.subprocess, 'run', side_effect=command), \
             mock.patch.object(self.verifier, 'check_contents', return_value=({'account_name': True}, {})):
            with self.assertRaisesRegex(ValueError, 'logical_size_matches_expected'):
                self.verifier.verify(seed, {'name': 'User', 'password': 'test-only-input'}, self.base, packed, expected_bytes=8192)
        report = json.loads((self.base / 'logs/seed-verification.json').read_text())
        self.assertEqual(report['logical_bytes'], 4096)
        self.assertEqual(report['expected_logical_bytes'], 8192)
        self.assertFalse(report['checks']['logical_size_matches_expected'])
        self.assertTrue(report['cleanup_complete'])


if __name__ == '__main__':
    unittest.main()

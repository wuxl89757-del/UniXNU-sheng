import contextlib
import importlib.util
import io
from pathlib import Path
import plistlib
import subprocess
import sys
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
EXPECTED_UUID = '11111111-2222-3333-4444-555555555555'


class AttachedImage:
    """Only the external macOS command boundary is simulated on Windows."""

    def __init__(self):
        self.attachment = {'system-entities': [
            {'dev-entry': '/dev/disk22', 'content-hint': 'Apple_APFS'},
            {'dev-entry': '/dev/disk23', 'content-hint': 'EF57347C-0000-11AA-AA11-00306543ECAC'},
            {'dev-entry': '/dev/disk23s1', 'volume-kind': 'apfs', 'mount-point': '/Volumes/System'},
        ]}
        self.host = {'ContainerReference': 'disk3', 'PhysicalStores': [{'DeviceIdentifier': 'disk0s2'}],
                     'Volumes': [{'DeviceIdentifier': 'disk3s1', 'Name': 'System'}]}
        self.own = {'ContainerReference': 'disk23', 'PhysicalStores': [{'DeviceIdentifier': 'disk22'}],
                    'Volumes': [{'DeviceIdentifier': 'disk23s1', 'Name': 'System'}]}
        self.containers = [self.host, self.own]
        # A host clone can have both the same label and the same UUID.
        self.volumes = {'disk3s1': {'VolumeName': 'System', 'VolumeUUID': EXPECTED_UUID},
                        'disk23s1': {'VolumeName': 'System', 'VolumeUUID': EXPECTED_UUID}}
        self.renamed = []
        self.detached = []

    def command(self, argv, **kwargs):
        command = argv[3:] if argv[:2] == ['sudo', '-n'] else argv
        output = b''
        if command[:2] == ['hdiutil', 'attach']:
            output = plistlib.dumps(self.attachment)
        elif command == ['diskutil', 'apfs', 'list', '-plist']:
            output = plistlib.dumps({'Containers': self.containers})
        elif command[:4] == ['diskutil', 'apfs', 'list', '-plist']:
            # This is the failing CI boundary: physical disk22 is not container disk23.
            return subprocess.CompletedProcess(argv, 1, b'', b'diskutil: APFS query failed for physical store\n')
        elif command[:3] == ['diskutil', 'info', '-plist']:
            output = plistlib.dumps(self.volumes[command[3]])
        elif command[:2] == ['diskutil', 'renameVolume']:
            self.volumes[command[2]]['VolumeName'] = command[3]
            self.renamed.append(command[2])
        elif command[:2] == ['hdiutil', 'detach']:
            self.detached.append(command[2])
        else:
            raise AssertionError('unexpected external command: ' + repr(command))
        return subprocess.CompletedProcess(argv, 0, output, b'')


class BuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(HERE))
        try:
            spec = importlib.util.spec_from_file_location('ci_build_rename_tests', HERE / 'ci-build.py')
            cls.build = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.build)
        finally:
            sys.path.remove(str(HERE))

    def rename(self, fixture):
        with mock.patch.object(self.build.subprocess, 'run', side_effect=fixture.command), \
                contextlib.redirect_stdout(io.StringIO()):
            self.build.rename_os(Path('fresh-OS.raw'), EXPECTED_UUID, {})

    def test_rename_binds_physical_store_to_its_different_container_and_ignores_host_clone(self):
        fixture = AttachedImage()
        self.rename(fixture)
        self.assertEqual(fixture.volumes['disk23s1']['VolumeName'], 'Macintosh HD')
        self.assertEqual(fixture.volumes['disk3s1']['VolumeName'], 'System')
        self.assertEqual(fixture.renamed, ['disk23s1'])
        self.assertEqual(fixture.detached, ['/dev/disk22'])

    def test_expected_uuid_only_on_host_cannot_rename_a_volume(self):
        fixture = AttachedImage()
        fixture.volumes['disk23s1']['VolumeUUID'] = 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'
        with self.assertRaisesRegex(ValueError, 'expected original volume UUID'):
            self.rename(fixture)
        self.assertEqual(fixture.renamed, [])
        self.assertEqual(fixture.detached, ['/dev/disk22'])

    def test_two_containers_claiming_own_physical_store_cannot_rename(self):
        fixture = AttachedImage()
        fixture.containers.append({'ContainerReference': 'disk24',
                                   'PhysicalStores': [{'DeviceIdentifier': 'disk22'}], 'Volumes': []})
        with self.assertRaisesRegex(ValueError, 'exactly one APFS container'):
            self.rename(fixture)
        self.assertEqual(fixture.renamed, [])
        self.assertEqual(fixture.detached, ['/dev/disk22'])

    def test_duplicate_expected_uuid_in_own_container_cannot_rename(self):
        fixture = AttachedImage()
        fixture.own['Volumes'].append({'DeviceIdentifier': 'disk23s2', 'Name': 'System'})
        fixture.volumes['disk23s2'] = {'VolumeName': 'System', 'VolumeUUID': EXPECTED_UUID}
        with self.assertRaisesRegex(ValueError, 'expected original volume UUID'):
            self.rename(fixture)
        self.assertEqual(fixture.renamed, [])
        self.assertEqual(fixture.detached, ['/dev/disk22'])

    def test_captured_failure_reports_stage_and_bounded_safe_stderr(self):
        stderr = (b'error: ' + b'x' * 500 + b'\n') * 10 + b'diskutil: APFS query failed - Container Reference unavailable\n'
        failed = subprocess.CompletedProcess([], 1, b'unused captured stdout', stderr)
        with mock.patch.object(self.build.subprocess, 'run', return_value=failed), \
                contextlib.redirect_stdout(io.StringIO()), \
                self.assertRaises(ValueError) as caught:
            self.build.run(['diskutil', 'apfs', 'list', '-plist'], {}, capture=True,
                           label='inspect APFS containers for own OS image')
        message = str(caught.exception)
        self.assertIn('inspect APFS containers for own OS image', message)
        self.assertIn('Container Reference unavailable', message)
        self.assertNotIn('unused captured stdout', message)
        self.assertLess(len(message), 2600)

    def test_captured_failure_withholds_shadowhash_and_private_key_material(self):
        for stderr in (b'error: ShadowHashData secret-material',
                       b'error: -----BEGIN PRIVATE KEY----- secret-material'):
            with self.subTest(stderr=stderr):
                failed = subprocess.CompletedProcess([], 1, b'', stderr)
                with mock.patch.object(self.build.subprocess, 'run', return_value=failed), \
                        contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaises(ValueError) as caught:
                    self.build.run(['diskutil', 'info', '-plist', 'disk23s1'], {}, capture=True,
                                   label='inspect own OS volume')
                self.assertNotIn('secret-material', str(caught.exception))
                self.assertNotIn('PRIVATE KEY', str(caught.exception))

    def test_private_stdin_and_password_are_not_exposed_by_failure(self):
        credentials = b'{"name":"User","password":"fixture-secret"}'
        failed = subprocess.CompletedProcess([], 1, credentials, b'error: fixture-secret invalid password')
        output = io.StringIO()
        with mock.patch.object(self.build.subprocess, 'run', return_value=failed), \
                contextlib.redirect_stdout(output), self.assertRaises(ValueError) as caught:
            self.build.run(['python', 'seed.py'], {}, private=credentials, label='create fresh seed')
        self.assertIn('[REDACTED]', str(caught.exception))
        self.assertNotIn('fixture-secret', output.getvalue() + str(caught.exception))
        self.assertNotIn('"password"', output.getvalue() + str(caught.exception))


if __name__ == '__main__':
    unittest.main()

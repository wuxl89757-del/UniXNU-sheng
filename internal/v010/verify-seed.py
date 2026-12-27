#!/usr/bin/env python3
"""Read-only verification of this build's packed Data seed; credentials are stdin JSON.

Install as <build-root>/work/verify-seed.py. The default seed is ../inputs/data.dbr
and the report is ../logs/seed-verification.json. No credentials are logged.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


class VerificationError(ValueError):
    """A controlled error message that contains no guest record values."""


def guest_path(root, relative, link_leaf=False):
    path = root
    parts = Path(relative).parts
    if Path(relative).is_absolute() or '..' in parts:
        raise VerificationError('Invalid guest path')
    for index, part in enumerate(parts):
        path /= part
        if path.is_symlink():
            if link_leaf and index == len(parts) - 1:
                return path
            raise VerificationError('Guest record path contains a symbolic link')
        if not path.resolve().is_relative_to(root):
            raise VerificationError('Guest record path leaves the verification mount')
    return path


def read_plist(root, relative):
    try:
        record = plistlib.loads(guest_path(root, relative).read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException) as error:
        raise VerificationError('Cannot read guest account or preference plist') from None
    if not isinstance(record, dict):
        raise VerificationError('Guest account or preference plist is not a dictionary')
    return record


def check_contents(mount, credentials):
    root = Path(mount).resolve()
    directory = 'private/var/db/dslocal/nodes/Default/'
    user = read_plist(root, directory + 'users/User.plist')
    admin = read_plist(root, directory + 'groups/admin.plist')
    account = {'name': 'User', 'uid': 501, 'home': '/Users/User', 'realname': 'User'}
    checks = {
        'account_name': credentials['name'] == 'User' and user.get('name') == ['User'],
        'account_uid_501': user.get('uid') == ['501'],
        'account_home': user.get('home') == ['/Users/User'] and guest_path(root, 'Users/User').is_dir(),
        'account_realname': user.get('realname') == ['User'],
        'account_admin': 'User' in admin.get('users', []) and
            bool(set(user.get('generateduid', [])) & set(admin.get('groupmembers', []))),
    }
    try:
        encoded = user['ShadowHashData']
        if not isinstance(encoded, list) or len(encoded) != 1 or not isinstance(encoded[0], bytes):
            raise ValueError()
        shadow = plistlib.loads(encoded[0])['SALTED-SHA512-PBKDF2']
        salt, iterations, entropy = shadow['salt'], shadow['iterations'], shadow['entropy']
        if not isinstance(salt, bytes) or not isinstance(entropy, bytes) or len(salt) != 32 or len(entropy) != 128 or \
                type(iterations) is not int or not 1 <= iterations <= 1000000:
            raise ValueError()
        calculated = hashlib.pbkdf2_hmac('sha512', credentials['password'].encode(), salt, iterations, len(entropy))
        checks['password_matches'] = hmac.compare_digest(calculated, entropy)
    except (KeyError, TypeError, ValueError, plistlib.InvalidFileException):
        raise VerificationError('Invalid supported account password record') from None
    human = []
    for path in guest_path(root, directory + 'users').glob('*.plist'):
        record = read_plist(root, path.relative_to(root).as_posix())
        try:
            uid = int(record['uid'][0])
        except (KeyError, IndexError, TypeError, ValueError):
            raise VerificationError('Account has invalid uid data') from None
        if uid >= 500:
            human.append(record.get('name'))
    checks['only_expected_human_account'] = human == [['User']]
    for label, relative in (
            ('system_locale', 'Library/Preferences/.GlobalPreferences.plist'),
            ('user_locale', 'Users/User/Library/Preferences/.GlobalPreferences.plist')):
        preferences = read_plist(root, relative)
        checks[label] = preferences.get('AppleLanguages') == ['zh-Hans'] and preferences.get('AppleLocale') == 'zh_CN'
    checks['timezone_shanghai'] = os.readlink(guest_path(root, 'private/etc/localtime', link_leaf=True)) == \
        '/var/db/timezone/zoneinfo/Asia/Shanghai'
    checks['automatic_timezone_disabled'] = read_plist(
        root, 'Library/Preferences/com.apple.timezone.auto.plist').get('Active') is False
    metadata = read_plist(root, 'Library/Preferences/org.unixnu.build.plist')
    checks['build_metadata'] = metadata == {'InternalBuildVersion': 'V0.1.0', 'Device': 'sheng', 'User': 'User'}
    return checks, account


def expand_sparse(blob, destination, packed):
    logical, extents = packed.regions(blob)  # Actual upstream API: (logical_bytes, [(offset, memoryview), ...]).
    with destination.open('xb') as output:
        output.truncate(logical)
        for offset, data in extents:
            output.seek(offset)
            output.write(data)
    return logical


def command(argv):
    result = subprocess.run(argv, capture_output=True, check=False)
    if result.returncode:
        raise VerificationError('Command failed: ' + ' '.join(argv[:2]))
    return result.stdout


def verify(seed, credentials, build_root, packed, expected_bytes=210 * 1024**3):
    work = build_root / 'work'
    work.mkdir(exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix='verify-seed-', dir=work))
    raw, point = scratch / 'seed.raw', scratch / 'mount'
    point.mkdir()
    owned = []
    attach_started = False
    failure = None
    report = {'ok': False, 'seed': str(seed), 'expected_logical_bytes': expected_bytes,
              'checks': {}, 'cleanup_complete': False}
    try:
        blob = seed.read_bytes()
        if not 0 < len(blob) <= 256 * 1024**2:
            raise VerificationError('Packed seed size is outside the supported bound')
        logical = expand_sparse(blob, raw, packed)
        report.update(packed_bytes=len(blob), logical_bytes=logical)
        attach_started = True
        attached = plistlib.loads(command([
            'hdiutil', 'attach', '-readonly', '-owners', 'on', '-nobrowse', '-noverify',
            '-imagekey', 'diskimage-class=CRawDiskImage', '-mountpoint', str(point), '-plist', str(raw)]))
        entities = attached.get('system-entities', [])
        # Only device names returned by OUR attach operation are candidates for detach.
        owned = sorted({entry['dev-entry'] for entry in entities
                        if re.fullmatch(r'/dev/disk\d+', entry.get('dev-entry', '')) and
                        entry.get('content-hint', '').upper() != 'EF57347C-0000-11AA-AA11-00306543ECAC'})
        if len(owned) != 1 or not any(entry.get('mount-point') == str(point) for entry in entities):
            raise VerificationError('Own image attachment has ambiguous devices or no expected mount')
        checks, account = check_contents(point, credentials)
        report.update(checks=checks, expected_account=account)
        info = plistlib.loads(command(['diskutil', 'info', '-plist', str(point)]))
        identity = str(uuid.UUID(info.get('VolumeUUID', ''))).upper()
        report['volume'] = {'name': 'Data' if info.get('VolumeName') == 'Data' else None, 'uuid': identity}
        checks['volume_name_data'] = info.get('VolumeName') == 'Data'
        checks['logical_size_matches_expected'] = logical == expected_bytes
        checks['mounted_readonly'] = info.get('ReadOnlyVolume') is True or info.get('ReadOnlyMedia') is True or info.get('Writable') is False
        failed = [name for name, value in checks.items() if value is not True]
        if failed:
            raise VerificationError('Seed checks failed: ' + ', '.join(failed))
        report['ok'] = True
    except Exception as error:
        message = str(error) if isinstance(error, VerificationError) else f'Verifier operation failed ({type(error).__name__})'
        failure = VerificationError(message)
        report['error'] = message
    finally:
        # An unknown attachment must never be recursively deleted while it may be mounted.
        cleanup_failed = attach_started and not owned
        for device in owned:
            try:
                result = subprocess.run(['hdiutil', 'detach', device], capture_output=True, check=False)
                if result.returncode:
                    result = subprocess.run(['hdiutil', 'detach', device, '-force'], capture_output=True, check=False)
                cleanup_failed |= result.returncode != 0
            except OSError:
                cleanup_failed = True
        cleanup_failed |= os.path.ismount(point)
        if not cleanup_failed:
            try:
                shutil.rmtree(scratch)
                report['cleanup_complete'] = True
            except OSError:
                cleanup_failed = True
        if cleanup_failed:
            failure = VerificationError(f'Own attachment cleanup is unconfirmed; retained temporary directory: {scratch}')
            report.update(ok=False, error=str(failure))
        logs = build_root / 'logs'
        logs.mkdir(exist_ok=True)
        target = logs / 'seed-verification.json'
        temporary = logs / ('seed-verification-' + uuid.uuid4().hex + '.tmp')
        try:
            temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    if failure:
        raise failure
    return report


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('seed', nargs='?', type=Path, default=root / 'inputs/data.dbr')
    parser.add_argument('--expected-bytes', type=int, required=True, help='expected packed logical capacity in bytes')
    args = parser.parse_args()
    if not 3 * 1024**3 <= args.expected_bytes <= 1024**4 or args.expected_bytes % 4096:
        raise VerificationError('--expected-bytes must be 4096-byte aligned and in 3..1024 GiB')
    if sys.platform != 'darwin' or os.geteuid() != 0:
        raise ValueError('Run on macOS as root; credentials must be JSON on stdin')
    try:
        credentials = json.loads(sys.stdin.read(65537))
        if not isinstance(credentials, dict) or credentials.get('name') != 'User' or \
                not isinstance(credentials.get('password'), str) or not credentials['password'] or '\0' in credentials['password']:
            raise ValueError()
    except (ValueError, TypeError):
        raise ValueError('stdin must contain name User and a nonempty password as JSON strings') from None
    source = root / 'UniXNU/drivers/DarwinBoot/Test/packed_ramdisk.py'
    spec = importlib.util.spec_from_file_location('verification_packed_ramdisk', source)
    packed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packed)
    result = verify(args.seed.expanduser().resolve(), credentials, root, packed, args.expected_bytes)
    print(json.dumps({'ok': result['ok'], 'password_matches': result['checks']['password_matches'],
                      'report': str(root / 'logs/seed-verification.json')}))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit(f'verify-seed: {error}') from None

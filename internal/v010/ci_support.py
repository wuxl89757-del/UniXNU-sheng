"""Portable CI bookkeeping; disk/image operations remain upstream or macOS tools."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

DATA_BYTES = 749467791360
MACOS_BYTES = 768172097536
ANDROID_BYTES = 274878693376
NAMES = ('OS', 'SystemOS', 'App')


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        while block := handle.read(8 * 1024**2):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def child_environment(workspace, original=None):
    result = dict(os.environ if original is None else original)
    result.pop('UNIXNU_LAB_PASSWORD', None)
    result.pop('SHENG_VENDOR_SOURCE', None)  # The upstream default is its pinned public mirror, never SSH/local data.
    # Discard inherited config injection and trust only this job's workspace.
    for key in tuple(result):
        if key.startswith(('GIT_CONFIG_KEY_', 'GIT_CONFIG_VALUE_')) or key in ('GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS'):
            result.pop(key)
    result.update(GIT_CONFIG_COUNT='2', GIT_CONFIG_KEY_0='safe.directory',
                  GIT_CONFIG_VALUE_0=str(workspace), GIT_CONFIG_KEY_1='safe.directory',
                  GIT_CONFIG_VALUE_1=str(Path(workspace) / '*'))
    return result


def apply_once(repository, patch, env):
    command = ['git', '-C', str(repository), 'apply']
    if subprocess.run(command + ['--check', str(patch)], env=env, capture_output=True).returncode == 0:
        subprocess.run(command + [str(patch)], env=env, check=True)
    elif subprocess.run(command + ['--reverse', '--check', str(patch)], env=env, capture_output=True).returncode:
        raise ValueError(f'local patch is neither applicable nor already applied: {patch.name}')


def validate_device_delta(paths):
    for path in paths:
        if path != '.github/workflows/internal-v010.yml' and not path.startswith('internal/v010/'):
            raise ValueError('unreviewed device source change from v1.0.0: ' + path)


def private_diagnostic(stderr, credentials):
    text = (stderr or b'').decode('utf-8', errors='replace')
    if re.search(r'shadowhash|salted-sha|private[-_ ]key|owner\.pem|[\'"](?:salt|entropy)[\'"]', text, re.I):
        return 'sensitive diagnostic content withheld'
    try:
        password = json.loads(credentials)['password']
    except (ValueError, TypeError, KeyError):
        password = ''
    if password:
        for variant in sorted({password, repr(password)[1:-1], json.dumps(password)[1:-1]}, key=len, reverse=True):
            text = text.replace(variant, '[REDACTED]')
    lines = [line[:400] for line in text.splitlines()
             if re.search(r'error|fail|cannot|denied|required|invalid|busy|not found', line, re.I)]
    return ' | '.join(lines[-6:]) or 'no safe stderr diagnostic was available'


def memory_evidence(stamp, configuration, command_line):
    defines = json.loads(stamp.read_text(encoding='utf-8'))
    if defines.get('SHENG_RAM_GB') != '16':
        raise ValueError('the actual UEFI FD stamp must contain SHENG_RAM_GB="16"')
    cpus = {}
    for key, value in re.findall(r'^\s*((?:CONFIG_)?[A-Z0-9_]*MAX_CPUS)\s*=\s*"?([0-9xa-fA-F]+)"?\s*$', configuration, re.M):
        cpus[key] = int(value, 0)
        if cpus[key] < 8:
            raise ValueError('kernel MAX_CPUS must be at least 8 when specified')
    words = shlex.split(command_line if isinstance(command_line, str) else ' '.join(command_line))
    window_auto = 'default-enabled'
    for word in words:
        key, separator, value = word.lstrip('-').partition('=')
        if key.lower() in ('maxmem', 'hw.memsize', 'memsize'):
            raise ValueError('payload must not override or cap physical memory: ' + key)
        if key.lower() == 'window-auto':
            if separator and value != '1':
                raise ValueError('payload window-auto must retain the automatic default or equal 1')
            window_auto = 'enabled'
    return {'sku_gib': 16, 'uefi_sheng_ram_gb': defines['SHENG_RAM_GB'],
            'window_auto': window_auto, 'automatic_high_banks': True,
            'necessary_reserved_regions': 'retained by the upstream firmware memory map',
            'kernel_max_cpus': cpus, 'hw_memsize_overridden': False, 'hardware_boot_tested': False}


def toml_text(data):
    def scalar(value):
        if isinstance(value, dict):
            return '{' + ', '.join(json.dumps(k) + ' = ' + scalar(v) for k, v in value.items()) + '}'
        if isinstance(value, list):
            return '[' + ', '.join(scalar(item) for item in value) + ']'
        if isinstance(value, (str, bool, int, float)):
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        raise ValueError('Unsupported TOML value in board configuration')
    lines = []
    def table(node, path):
        if path:
            lines.extend(('', '[' + '.'.join(json.dumps(part) for part in path) + ']'))
        lines.extend(json.dumps(k) + ' = ' + scalar(v) for k, v in node.items() if not isinstance(v, dict))
        for key, value in node.items():
            if isinstance(value, dict):
                table(value, path + (key,))
    table(data, ())
    return '\n'.join(lines) + '\n'


def runtime_seed(record, workspace):
    item = record['inputs']['data_ramdisk']
    path = Path(item['path']).resolve()
    if not path.is_relative_to(Path(workspace).resolve()):
        raise ValueError('final runtime seed leaves the CI workspace')
    if not path.is_file() or sha256(path) != item['sha256']:
        raise ValueError('final runtime seed hash mismatch')
    return path


def install_raw_cache(exported, target, created_sources):
    cleanup = []
    for source in set(created_sources):
        if source == target:
            continue
        if (source.is_symlink() or source.parent.resolve() != target.parent.resolve() or
                source.suffix.lower() not in ('.dmg', '.aea', '.img', '.im4p')):
            raise ValueError('refusing to remove an unexpected source cache path')
        cleanup.append(source)
    os.replace(exported, target)
    for source in cleanup:
        source.unlink(missing_ok=True)


def move_checked(source, target):
    if source.is_symlink() or not source.is_file() or target.exists():
        raise ValueError('artifact move requires a regular source and a new target')
    expected = sha256(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    os.replace(source, target)
    if sha256(target) != expected:
        raise ValueError('artifact move hash mismatch')


def storage_layout(root_bytes):
    pages = DATA_BYTES // 4096
    bitmap = (pages + 32767) // 32768
    store = 4096 + bitmap * 4096 + DATA_BYTES
    aligned = (root_bytes + 4095) // 4096 * 4096
    remaining = MACOS_BYTES - aligned - 4194304 - 1073741824 - store
    if remaining < 0:
        raise ValueError('root and Data store do not fit the macos partition')
    return {'schema_version': 1, 'internal_build_version': 'V0.1.0', 'device': 'sheng',
            'logical_block_size_bytes': 4096,
            'android': {'gpt_partition_name': 'userdata', 'partition_bytes': ANDROID_BYTES,
                        'preserve_existing_partition': True},
            'macos': {'gpt_partition_name': 'macos', 'partition_bytes': MACOS_BYTES,
                      'root_image_bytes': root_bytes, 'root_image_aligned_bytes': aligned,
                      'root_guard_bytes': 4194304, 'log_reserve_bytes': 1073741824,
                      'data_logical_bytes': DATA_BYTES, 'data_pages': pages,
                      'store_header_bytes': 4096, 'store_bitmap_blocks': bitmap,
                      'store_bitmap_bytes': bitmap * 4096, 'store_total_bytes': store,
                      'remaining_alignment_bytes': remaining}}


def verify_sums(directory):
    for line in (directory / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        expected, relative = line.split('  ', 1)
        path = (directory / relative).resolve()
        if not path.is_relative_to(directory.resolve()) or sha256(path) != expected:
            raise ValueError('release checksum mismatch: ' + relative)


def seal_release(directory, metadata):
    ready, release = directory / 'BUILD-VERIFIED.json', directory / 'release.json'
    temporary = None
    if ready.exists() or release.exists():
        raise ValueError('refusing to seal an existing release')
    files = sorted(path for path in directory.rglob('*') if path.is_file())
    artifacts = {path.relative_to(directory).as_posix(): {'bytes': path.stat().st_size, 'sha256': sha256(path)}
                 for path in files}
    try:
        write_json(release, {**metadata, 'ready': True, 'artifacts': artifacts, 'hardware_boot_tested': False})
        files.append(release)
        sums = ''.join(sha256(path) + '  ' + path.relative_to(directory).as_posix() + '\n'
                       for path in sorted(files))
        (directory / 'SHA256SUMS').write_text(sums, encoding='utf-8')
        verify_sums(directory)
        with tempfile.NamedTemporaryFile(dir=directory, prefix='.verified-', suffix='.tmp', delete=False) as handle:
            temporary = Path(handle.name)
        write_json(temporary, {'internal_build_version': 'V0.1.0', 'all_checks_passed': True,
                               'hardware_boot_tested': False})
        os.replace(temporary, ready)
        temporary = None
    except Exception:
        release.unlink(missing_ok=True)
        ready.unlink(missing_ok=True)
        raise
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)

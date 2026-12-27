#!/usr/bin/env python3
"""Fresh macOS CI build. Never connects to a device or a remote build host."""
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tomllib
import uuid

from ci_support import (DATA_BYTES, MACOS_BYTES, NAMES, apply_once, child_environment,
                        install_raw_cache, memory_evidence, move_checked, private_diagnostic,
                        runtime_seed, seal_release, validate_device_delta,
                        sha256, storage_layout, toml_text, write_json)

HERE = Path(__file__).resolve().parent
CORE_REV = '24d4779e28a6536f18d42bdcb1ea5ce8f5a09009'
DEVICE_BASE = '57c106525f340cb869d4f6f98501bc7a1fcbc054'
UEFI_REV = 'f8cd5789f33614fabee0901fbb512b050efbaa58'
METAL_REV = '7b8620cbd28a257d87d67d1ce3298dd4ad7f8911'
UFS_REV = 'd9cdb02ce0f9a601224612cbbc791dc71c101801'
PROFILE = 'macos-27.3-26C5035r'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(argv, env, *, elevated=False, private=False, capture=False, label=None):
    argv = [str(item) for item in argv]
    if label:
        print('ci-build: ' + label, flush=True)
    if elevated:
        preserve = [key for key in env if key.startswith('GIT_CONFIG_') or key in
                    ('UNIXNU_ROOT', 'UNIXNU_OUT', 'UNIXNU_DEVICE', 'UNIXNU_IPSW', 'UNIXNU_IPSW_JOBS')]
        argv = ['sudo', '-n', '--preserve-env=' + ','.join(sorted(preserve)), *argv]
    result = subprocess.run(argv, env=env, input=private if isinstance(private, bytes) else None,
                            capture_output=bool(private) or capture)
    if result.returncode:
        # Captured failures expose only a filtered, bounded stderr summary, never stdin or stdout.
        detail = '; ' + private_diagnostic(result.stderr, private) if private or capture else ''
        raise ValueError(f'{label or Path(argv[-1]).name}: command failed (exit {result.returncode}){detail}')
    return result.stdout


def revision(path, env):
    return run(['git', '-C', path, 'rev-parse', 'HEAD'], env, capture=True).decode().strip()


def context(core, device, extra):
    sys.path.insert(0, str(core / 'scripts'))
    from unixnu.cli import parser
    from unixnu.config import Context
    return Context(parser().parse_args(['status', '-D', str(device), '--os', PROFILE, *extra]))


def export_raw(source, destination, expected):
    """Elevated subprocess: use upstream's actual UDIF/raw decoding interface."""
    sys.path.insert(0, str(Path(os.environ['UNIXNU_ROOT']) / 'scripts'))
    from unixnu.userdata import disk_blocks, image_size
    require(not destination.exists(), 'raw output already exists; require a fresh job directory')
    size, done = image_size(source), 0
    import hashlib
    digest = hashlib.sha256()
    blocks = disk_blocks(source, size)
    try:
        with destination.open('xb') as output:
            for data in blocks:
                output.write(data)
                digest.update(data)
                done += len(data)
    finally:
        blocks.close()
    require(done == size, 'upstream raw export returned an incomplete image')
    require(digest.hexdigest() == expected, 'raw source differs from the selected OS profile pin')


def rename_os(raw, expected_uuid, env):
    attached = plistlib.loads(run(['hdiutil', 'attach', '-readwrite', '-nobrowse', '-owners', 'on',
                                  '-imagekey', 'diskimage-class=CRawDiskImage', '-plist', raw],
                                 env, elevated=True, capture=True, label='attach own OS copy'))
    entities = attached.get('system-entities', [])
    physical = {entry['dev-entry'] for entry in entities
                if re.fullmatch(r'/dev/disk\d+', entry.get('dev-entry', '')) and
                entry.get('content-hint', '').upper() != 'EF57347C-0000-11AA-AA11-00306543ECAC'}
    require(len(physical) == 1, 'own OS image attachment has ambiguous physical devices')
    owned = physical.pop()
    try:
        # The attached physical store can differ from its synthesized APFS container reference.
        listing = plistlib.loads(run(['diskutil', 'apfs', 'list', '-plist'], env, capture=True,
                                     label='inspect APFS containers for own OS image'))
        containers = [entry for entry in listing.get('Containers', []) if any(
            store.get('DeviceIdentifier') == owned.removeprefix('/dev/') for store in entry.get('PhysicalStores', []))]
        require(len(containers) == 1, 'own OS physical store does not identify exactly one APFS container')
        matches = []
        for volume in containers[0].get('Volumes', []):
            identifier = volume.get('DeviceIdentifier', '')
            require(re.fullmatch(r'disk\d+s\d+', identifier), 'unexpected own APFS volume identifier')
            info = plistlib.loads(run(['diskutil', 'info', '-plist', identifier], env, capture=True,
                                      label='inspect volume in own OS image'))
            if str(info.get('VolumeUUID', '')).upper() == expected_uuid.upper():
                matches.append(identifier)
        require(len(matches) == 1, 'own OS copy does not contain the expected original volume UUID')
        run(['diskutil', 'renameVolume', matches[0], 'Macintosh HD'], env, elevated=True,
            label='rename only the expected volume in own OS image')
        info = plistlib.loads(run(['diskutil', 'info', '-plist', matches[0]], env, capture=True,
                                  label='verify renamed OS volume and original UUID'))
        require(info.get('VolumeName') == 'Macintosh HD' and str(info.get('VolumeUUID', '')).upper() == expected_uuid.upper(),
                'OS rename failed or changed the original volume UUID')
    finally:
        run(['hdiutil', 'detach', owned], env, elevated=True, label='detach own OS copy')


def copy_checked(source, destination):
    require(source.is_file() and not source.is_symlink(), 'artifact missing or symbolic link: ' + str(source))
    destination.parent.mkdir(parents=True, exist_ok=True)
    expected = sha256(source)
    shutil.copyfile(source, destination)
    require(sha256(destination) == expected, 'artifact copy hash mismatch: ' + destination.name)


def build():
    password = os.environ.pop('UNIXNU_LAB_PASSWORD', '')
    name = os.environ.get('UNIXNU_LAB_USER', 'User')
    require(name == 'User' and password and '\0' not in password, 'a nonempty UNIXNU_LAB_PASSWORD and user User are required')
    credentials = (json.dumps({'name': name, 'password': password}) + '\n').encode()
    password = None
    require(sys.platform == 'darwin', 'a macOS runner is required')
    workspace = Path(os.environ['BUILD_ROOT']).resolve()
    core = Path(os.environ['UNIXNU_ROOT']).resolve()
    device = Path(os.environ['DEVICE_ROOT']).resolve()
    uefi = Path(os.environ['UEFI_ROOT']).resolve()
    output = Path(os.environ['OUTPUT_DIR']).resolve()
    for path in (core, device, uefi, output):
        require(path.is_relative_to(workspace) and path != workspace, 'all build paths must stay below BUILD_ROOT')
    require(not output.exists(), 'OUTPUT_DIR already exists; refuse a stale release')
    env = child_environment(workspace)
    env.update(UNIXNU_ROOT=str(core), UNIXNU_DEVICE=str(device), UNIXNU_UEFI=str(uefi),
               UNIXNU_NATIVEMETAL_DIR=str(core / 'drivers/NativeMetal'),
               NATIVE_METAL_DIR=str(core / 'drivers/NativeMetal'), UNIXNU_GPU_BACKEND='native',
               UNIXNU_PAGE_SIZE='16384', SHENG_RAM_GB='16')
    require(env.get('UNIXNU_ALLOW_MISSING_FIRMWARE', '') not in ('1', 'true'), 'complete firmware inputs are required')
    os.environ.update(env)  # Context and upstream imports use the same secret-free environment.
    run(['sudo', '-n', 'true'], env, label='check noninteractive image privileges')
    require(revision(core, env) == CORE_REV, 'core revision differs from the CI pin')
    require(revision(uefi, env) == UEFI_REV, 'UEFI revision differs from the CI pin')
    run(['git', '-C', device, 'merge-base', '--is-ancestor', DEVICE_BASE, 'HEAD'], env,
        label='check device fork descends from v1.0.0')
    delta = run(['git', '-C', device, 'diff', '--name-only', '-z', DEVICE_BASE, 'HEAD'], env, capture=True)
    validate_device_delta([path for path in delta.decode('utf-8').split('\0') if path])
    ufs = device / 'drivers/ShengUfs'
    require(revision(ufs, env) == UFS_REV, 'ShengUfs revision differs from the CI pin')
    require(revision(core / 'drivers/NativeMetal', env) == METAL_REV, 'NativeMetal revision differs from the CI pin')
    apply_once(core, HERE / 'localpatches/seed-data-grow-bytes.patch', env)
    apply_once(ufs, HERE / 'localpatches/sheng-ufs-macos.patch', env)
    extra = ['--local-module', 'driver:NativeMetal=' + str(core / 'drivers/NativeMetal'),
             '--local-module', 'driver:ShengUfs=' + str(ufs)]
    cli = [sys.executable, core / 'unixnu']
    common = ['-D', device, '--os', PROFILE, *extra]
    for argv in (['defconfig', 'sheng_macos_defconfig'], ['fetch'], ['tree']):
        run([*cli, *argv, *common], env, label='upstream ' + argv[0])
    ctx = context(core, device, extra)
    for relative in ('kernel/kernel.macho', 'runtime/inputs.json', 'package.manifest.json', 'boot/boot.img'):
        require(not (ctx.work / relative).exists(), 'fresh CI refuses an existing build artifact: ' + relative)
    official_ipsw = ctx.board['ipsw']['url']
    require(official_ipsw.startswith('https://updates.cdn-apple.com/'), 'the pinned official Apple IPSW URL is required')
    env['UNIXNU_IPSW'] = official_ipsw
    os.environ['UNIXNU_IPSW'] = official_ipsw
    require(revision(ctx.tree / 'drivers/NativeMetal', env) == METAL_REV, 'resolved NativeMetal pin mismatch')
    require(revision(ctx.tree / 'drivers/ShengUfs', env) == UFS_REV, 'resolved ShengUfs pin mismatch')
    openssl = run(['brew', '--prefix', 'openssl@3'], env, capture=True).decode().strip()
    require((Path(openssl) / 'include/openssl/evp.h').is_file(), 'OpenSSL 3 development headers are required')
    run([sys.executable, ufs / 'tests/check_root_path_host.py', '--output', workspace / 'work/ufs-host',
         '--openssl-prefix', openssl], env, label='native root-layout and diagnostics host tests')
    from unixnu.ipsw import Ipsw
    from unixnu import runtime, userdata, pipeline, firmware
    scratch = workspace / 'work'
    inputs = workspace / 'inputs'
    scratch.mkdir(exist_ok=True); inputs.mkdir(exist_ok=True)
    raw_dir = inputs / 'fresh-root'
    raw_dir.mkdir()  # An existing installation or previous run is never reused.
    source = Ipsw(ctx)
    raw = {}
    origin_records = set()
    original_root = dict(ctx.board['root'])
    try:
        windows = {entry['name']: entry['component'] for entry in ctx.board['userdata']['windows']}
        require(set(windows) == set(NAMES), 'exactly OS, SystemOS and App root windows are required')
        for window in NAMES:
            archive = source.cache / Path(source.member(windows[window])).name
            require(not (source.cache / (window + '.raw.dmg')).exists(),
                    'fresh CI refuses a preexisting raw root-window cache')
            plain = archive.with_suffix('') if archive.suffix == '.aea' else archive
            origin_records.update((archive.with_suffix(archive.suffix + '.json'),
                                   plain.with_suffix(plain.suffix + '.json')))
            possible = {archive, archive.with_suffix('') if archive.suffix == '.aea' else archive,
                        source.cache / (window + '.raw.dmg')}
            existed = {path for path in possible if path.exists()}
            image = source.disk_image(windows[window])  # May be UDIF; never assume raw.
            raw[window] = raw_dir / (window + '.raw')
            run([sys.executable, HERE / 'ci-build.py', 'export-raw', image, raw[window],
                 original_root[window.lower() + '_image_sha256']], env, elevated=True,
                label='export raw ' + window + ' with upstream disk_blocks/image_size')
            if window == 'OS':
                rename_os(raw[window], original_root['os_volume_uuid'], env)
            target = source.cache / (window + '.raw.dmg')
            # Move the verified raw copy, then discard only this job's own official
            # temporary AEA/UDIF inputs. Origin/decryption JSON records are retained.
            install_raw_cache(raw[window], target, [path for path in possible if path not in existed])
            raw[window] = target
    finally:
        source.zip.close(); source.stream.close()
    board_path = device / 'board.toml'
    board = tomllib.loads(board_path.read_text(encoding='utf-8'))
    override = board.setdefault('os_overrides', {}).setdefault(PROFILE, {}).setdefault('root', {})
    for window in NAMES:
        prefix = window.lower()
        override[prefix + '_image_sha256'] = sha256(raw[window])
        override[prefix + '_volume_uuid'] = original_root[prefix + '_volume_uuid']
    board_path.write_text(toml_text(board), encoding='utf-8')
    ctx = context(core, device, extra)
    profile = inputs / 'verification-profile.toml'
    profile.write_text(toml_text({'root': ctx.board['root']}), encoding='utf-8')
    policies = ctx.work / 'policies'
    args = [sys.executable, core / 'scripts/make-root-policies.py', '--tree', ctx.tree, '--output', policies]
    for window in NAMES:
        args += ['--window', window + '=' + str(raw[window]) + ':' + original_root[window.lower() + '_volume_uuid']]
    run(args, env, label='sign fresh root policies and verify every original block with C')
    base, grown = inputs / 'fresh-base-3g.dbr', inputs / 'fresh-data.dbr'
    require(not base.exists() and not grown.exists(), 'fresh seed outputs already exist')
    run([sys.executable, HERE / 'make-seed.py', raw['OS'], base, '--gib', '3', '--user-stdin', '--skip-setup'],
        env, elevated=True, private=credentials, label='create fresh 3 GiB User installation seed')
    base_uuid = runtime.seed_uuid(ctx.tree, base)
    run([sys.executable, core / 'scripts/seed-data-grow.py', '--bytes', str(DATA_BYTES), base, grown],
        env, elevated=True, label='grow only the fresh seed to the exact Data capacity')
    require(runtime.seed_uuid(ctx.tree, grown) == base_uuid, 'Data UUID changed while growing the seed')
    run(['bash', device / 'scripts/package.sh', '--unixnu', core, '--os', 'macos', '--page-size', '16k',
         '--ram', '16gb', '--gpu-backend', 'native', '--data-ramdisk', grown, '--uefi', uefi, '-j', '3', *extra],
        env, label='single upstream kernel/runtime/firmware/package build')
    # Build the immutable root layout only after the authenticated policy tables exist.
    args = [*cli, 'build', 'userdata', *common]
    for window in NAMES:
        args += ['--object', window + '.vroot=' + str(ctx.tree / 'build' / ('verified-root-' + window) / 'hashes.bin')]
    run(args, env, elevated=True, label='assemble root image with three authenticated vroot tables')
    _, root_image, root_report = userdata.paths(ctx)
    run(['chown', str(os.getuid()) + ':' + str(os.getgid()), root_report.parent, root_report], env, elevated=True)
    report = json.loads(root_report.read_text())
    report.update(userdata_bytes=MACOS_BYTES, flash_command='fastboot flash macos userdata-root.img')
    write_json(root_report, report)  # Metadata only; no device command is executed.
    runtime_path = ctx.work / 'runtime/inputs.json'
    runtime_inputs = json.loads(runtime_path.read_text())
    actual_seed = runtime_seed(runtime_inputs, workspace)
    require(runtime.seed_uuid(ctx.tree, actual_seed) == base_uuid == runtime_inputs['data_volume_uuid'],
            'final runtime seed is not the newly created installation UUID')
    shutil.copyfile(HERE / 'verify-seed.py', scratch / 'verify-seed.py')
    run([sys.executable, scratch / 'verify-seed.py', actual_seed, '--expected-bytes', str(DATA_BYTES)],
        env, elevated=True, private=credentials, label='verify actual runtime-bound seed and password via stdin')
    credentials = None
    root_verification = workspace / 'logs/root-readback.json'
    root_verification.parent.mkdir(exist_ok=True)
    run([sys.executable, HERE / 'verify-root.py', root_image, root_report, '--profile', profile,
         '--tree', ctx.tree, '--policies', policies, '--output', root_verification], env,
        label='independent complete root image readback and C policy verification')
    seed_verification = workspace / 'logs/seed-verification.json'
    seed_record = json.loads(seed_verification.read_text())
    require(seed_record.get('ok') is True and seed_record.get('cleanup_complete') is True and
            seed_record.get('volume', {}).get('uuid') == base_uuid, 'final seed evidence did not pass')
    require(json.loads(root_verification.read_text()).get('verification') == 'passed', 'root readback evidence did not pass')
    files = pipeline.outputs(ctx)
    manifest_path = ctx.work / 'package.manifest.json'
    manifest = json.loads(manifest_path.read_text())
    require(manifest['runtime']['data_volume_uuid'] == base_uuid, 'package manifest Data UUID mismatch')
    for key, path in files.items():
        require(sha256(path) == manifest['outputs'][key]['sha256'], 'package manifest hash mismatch: ' + key)
    for key, item in runtime_inputs['inputs'].items():
        require(sha256(Path(item['path'])) == item['sha256'] == manifest['runtime']['inputs'][key],
                'package/runtime input hash mismatch: ' + key)
    boot16 = ctx.work / 'boot/boot-16gb.img'
    require(sha256(boot16) == sha256(files['boot.img']), '16 GiB boot image differs from the verified package')
    fd = firmware.fd_path(ctx, uefi)
    stamp = fd.parents[1] / '.unixnu-defines.json'
    require(fd.is_file(), 'the actual packaged UEFI firmware FD is missing')
    actual_arguments = pipeline.command_line(ctx)
    require(actual_arguments == manifest['kernel_command_line'], 'package/payload kernel arguments differ')
    memory = memory_evidence(stamp, ctx.config_path.read_text(), actual_arguments)
    memory.update(uefi_fd_path=str(fd), uefi_fd_sha256=sha256(fd), defines_stamp_sha256=sha256(stamp))
    layout = storage_layout(root_image.stat().st_size)
    output.mkdir(parents=True)
    deliveries = {'boot-16gb.img': boot16, 'payload.img': files['payload.img'], 'kernel.macho': files['kernel.macho'],
                  'kernel.macho.json': ctx.work / 'kernel/kernel.macho.json', 'userdata-root.img': root_image,
                  'userdata-root.json': root_report, 'data.dbr': actual_seed, 'inputs.json': runtime_path,
                  'package.manifest.json': manifest_path, 'root-readback.json': root_verification,
                  'seed-verification.json': seed_verification, 'verification-profile.toml': profile}
    for relative, path in deliveries.items():
        if path == root_image:
            move_checked(path, output / relative)
        else:
            copy_checked(path, output / relative)
    for window in NAMES:
        for filename in ('manifest.header.bin', 'trusted-key.bin', 'verification.json'):
            copy_checked(policies / window / filename, output / 'public-integrity' / window / filename)
    for record in sorted(origin_records):
        if record.is_file():
            copy_checked(record, output / 'public-integrity/source-records' / record.name)
    copy_checked(stamp, output / 'public-integrity/uefi-defines.json')
    write_json(output / 'memory-verification.json', memory)
    write_json(output / 'storage-layout.json', layout)
    seal_release(output, {'internal_build_version': 'V0.1.0', 'device': 'sheng', 'os_profile': PROFILE,
                         'first_install': True, 'fresh_build': True, 'history_artifacts_used': False,
                         'root_source': 'official Apple IPSW members verified against the selected profile',
                         'official_ipsw_url': official_ipsw, 'official_ipsw_build': ctx.board['ipsw']['build'],
                         'os_volume_name': 'Macintosh HD',
                         'memory_configuration': memory,
                         'data_volume_uuid': base_uuid, 'core_revision': CORE_REV,
                         'device_revision': revision(device, env), 'device_base_revision': DEVICE_BASE,
                         'uefi_revision': UEFI_REV, 'native_metal_revision': METAL_REV, 'sheng_ufs_revision': UFS_REV})
    print('ci-build: verified V0.1.0 artifact directory assembled', flush=True)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 4 and argv[0] == 'export-raw':
        export_raw(Path(argv[1]), Path(argv[2]), argv[3])
    elif not argv:
        build()
    else:
        raise ValueError('unsupported CI helper arguments')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Do not expose subprocess objects, stdin or arbitrary environment values.
        message = str(error) if isinstance(error, (ValueError, OSError)) or type(error).__module__ == 'unixnu.util' else type(error).__name__
        raise SystemExit('ci-build: ' + message) from None

#!/usr/bin/env python3
"""V0.1.0 customization of a NEW macOS Data seed for sheng.

All arguments belong to the upstream make-macos-data-seed.py. Supply the
administrator named User through its --user-stdin or --user option. This wrapper
does not read credentials, change the Data volume name, or select --skip-setup
and --auto-login. UNIXNU_ROOT selects the core checkout; the default is ../UniXNU
relative to this script, matching <build-root>/work/make-seed.py.
"""
import importlib.util
import os
from pathlib import Path, PurePosixPath
import plistlib
import sys
import tempfile
import uuid


LOCALE = {"AppleLanguages": ["zh-Hans"], "AppleLocale": "zh_CN"}
TIMEZONE = "/var/db/timezone/zoneinfo/Asia/Shanghai"
METADATA = {"InternalBuildVersion": "V0.1.0", "Device": "sheng", "User": "User"}
SYSTEM_PREFS = "Library/Preferences/.GlobalPreferences.plist"
USER_PREFS = "Users/User/Library/Preferences/.GlobalPreferences.plist"
AUTO_TIMEZONE_PREFS = "Library/Preferences/com.apple.timezone.auto.plist"
BUILD_PREFS = "Library/Preferences/org.unixnu.build.plist"
LOCALTIME = "private/etc/localtime"


def _mount_root(mount):
    path = Path(mount)
    if ".." in path.parts or path.is_symlink() or _is_junction(path):
        raise ValueError("Data mount must be a real directory without parent traversal")
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Data mount is not a directory")
    return root


def _is_junction(path):
    # Python 3.11 on macOS has no junction API; Windows tests also reject junctions.
    return getattr(path, "is_junction", lambda: False)()


def _checked_path(root, relative, *, allow_leaf_symlink=False):
    parts = PurePosixPath(relative).parts
    if not parts or PurePosixPath(relative).is_absolute() or any(part in (".", "..") for part in parts):
        raise ValueError("Only paths below the Data mount are allowed")
    path = root
    for index, part in enumerate(parts):
        path = path / part
        leaf = index == len(parts) - 1
        linked = path.is_symlink() or _is_junction(path)
        if linked:
            if leaf and allow_leaf_symlink and path.is_symlink():
                # localtime intentionally points at an absolute GUEST path. Never resolve it.
                return path
            raise ValueError(f"Refusing a symbolic link in Data customization path: {path}")
        if not path.resolve(strict=False).is_relative_to(root):
            raise ValueError(f"Data customization path leaves its mount: {path}")
        if not leaf and path.exists() and not path.is_dir():
            raise ValueError(f"Data customization parent is not a directory: {path}")
    return path


def _validate_targets(root, name):
    if name != "User":
        raise ValueError("This build requires the new administrator short name User")
    paths = {}
    for relative in (SYSTEM_PREFS, USER_PREFS, AUTO_TIMEZONE_PREFS, BUILD_PREFS):
        path = _checked_path(root, relative)
        if path.exists() and not path.is_file():
            raise ValueError(f"Preference target is not a regular file: {path}")
        paths[relative] = path
    paths[LOCALTIME] = _checked_path(root, LOCALTIME, allow_leaf_symlink=True)
    if paths[LOCALTIME].exists() and paths[LOCALTIME].is_dir():
        raise ValueError("localtime must be a file or symbolic link")
    return paths


def _read_preferences(path):
    if not path.exists():
        return {}
    data = plistlib.loads(path.read_bytes())
    if not isinstance(data, dict):
        raise ValueError(f"Preference plist must contain a dictionary: {path}")
    return data


def _ensure_parent(root, relative, uid=501, gid=20):
    path = root
    parts = PurePosixPath(relative).parts[:-1]
    for index, part in enumerate(parts):
        path = path / part
        _checked_path(root, path.relative_to(root).as_posix())
        if path.exists():
            if not path.is_dir():
                raise ValueError(f"Preference parent is not a directory: {path}")
            continue
        user_owned = parts[:2] == ("Users", "User") and index >= 1
        path.mkdir(mode=0o700 if user_owned else 0o755)
        os.lchown(path, uid if user_owned else 0, gid if user_owned else 0)


def _write_preferences(root, relative, data, uid=0, gid=0):
    _ensure_parent(root, relative)
    path = _checked_path(root, relative)
    fd, temporary_name = tempfile.mkstemp(prefix=".v010-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as output:
            plistlib.dump(data, output, fmt=plistlib.FMT_BINARY, sort_keys=True)
        temporary.chmod(0o600 if uid else 0o644)
        # Replacing the directory entry also avoids modifying an existing hard-linked inode.
        _checked_path(root, relative)
        os.replace(temporary, path)
        os.lchown(path, uid, gid)
    finally:
        temporary.unlink(missing_ok=True)


def _set_localtime(root):
    _ensure_parent(root, LOCALTIME)
    path = _checked_path(root, LOCALTIME, allow_leaf_symlink=True)
    temporary = path.with_name(".localtime-v010-" + uuid.uuid4().hex)
    try:
        temporary.symlink_to(TIMEZONE)
        os.lchown(temporary, 0, 0)
        # os.replace replaces an old link itself and never opens its target.
        _checked_path(root, LOCALTIME, allow_leaf_symlink=True)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def customize_seed(mount, name, uid=501, gid=20):
    """Customize only the supplied new Data mount, preserving unrelated preferences."""
    root = _mount_root(mount)
    paths = _validate_targets(root, name)
    # Validate and read every input before any customization is written.
    system = _read_preferences(paths[SYSTEM_PREFS])
    user = _read_preferences(paths[USER_PREFS])
    automatic = _read_preferences(paths[AUTO_TIMEZONE_PREFS])
    system.update(LOCALE)
    user.update(LOCALE)
    automatic["Active"] = False
    _write_preferences(root, SYSTEM_PREFS, system)
    _write_preferences(root, USER_PREFS, user, uid, gid)
    _write_preferences(root, AUTO_TIMEZONE_PREFS, automatic)
    _write_preferences(root, BUILD_PREFS, METADATA)
    _set_localtime(root)


def install_hook(upstream):
    """Keep upstream home creation, then customize the fresh mounted seed."""
    original = upstream.add_home

    def add_home(template, mount, name, uid=501, gid=20):
        # Preflight before upstream's ditto/chown can encounter a dangerous parent.
        _validate_targets(_mount_root(mount), name)
        original(template, mount, name, uid=uid, gid=gid)
        customize_seed(mount, name, uid, gid)

    upstream.add_home = add_home


def main():
    root = Path(os.environ.get("UNIXNU_ROOT") or Path(__file__).resolve().parent / "../UniXNU").expanduser().resolve()
    source = root / "scripts/make-macos-data-seed.py"
    if not source.is_file() or source.resolve() == Path(__file__).resolve():
        raise ValueError(f"Upstream seed builder not found: {source}")
    sys.path.insert(0, str(source.parent))
    spec = importlib.util.spec_from_file_location("v010_upstream_macos_seed", source)
    upstream = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upstream)
    install_hook(upstream)
    upstream.main()  # sys.argv is deliberately passed through unchanged.


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(f"make-seed: {error}") from None

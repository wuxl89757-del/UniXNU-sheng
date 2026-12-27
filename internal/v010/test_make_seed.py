"""Local checks for the V0.1.0 wrapper; no macOS disks are created."""
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "make-seed.py"


class SeedWrapperTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "The independent seed wrapper is missing")
        spec = importlib.util.spec_from_file_location("v010_make_seed", SCRIPT)
        self.wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.wrapper)
        self.temp = tempfile.TemporaryDirectory(prefix="test-seed-", dir=HERE)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.mount = self.base / "new-data"
        self.mount.mkdir()
        self.ownership = []
        for function in ("chown", "lchown"):
            patcher = mock.patch.object(
                self.wrapper.os, function,
                side_effect=lambda path, uid, gid: self.ownership.append((Path(path), uid, gid)),
                create=True,
            )
            patcher.start()
            self.addCleanup(patcher.stop)
        if os.name == "nt":
            # The Windows account cannot create symlinks. POSIX runs exercise the
            # real link operation; the other Windows checks still use real files.
            patcher = mock.patch.object(self.wrapper, "_set_localtime", return_value=None)
            patcher.start()
            self.addCleanup(patcher.stop)

    def write_plist(self, relative, data):
        path = self.mount / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(plistlib.dumps(data))
        return path

    def read_plist(self, relative):
        return plistlib.loads((self.mount / relative).read_bytes())

    def test_merges_system_and_user_preferences_and_keeps_owners(self):
        self.write_plist("Library/Preferences/.GlobalPreferences.plist", {
            "AppleLanguages": ["en"], "Unrelated": {"Keep": True},
        })
        user_pref = self.write_plist("Users/User/Library/Preferences/.GlobalPreferences.plist", {
            "AppleLocale": "en_US", "UnrelatedUser": 42,
        })
        self.write_plist("Library/Preferences/com.apple.timezone.auto.plist", {
            "Active": True, "Other": "preserve",
        })

        self.wrapper.customize_seed(self.mount, "User")

        self.assertEqual(self.read_plist("Library/Preferences/.GlobalPreferences.plist"), {
            "AppleLanguages": ["zh-Hans"], "AppleLocale": "zh_CN", "Unrelated": {"Keep": True},
        })
        self.assertEqual(self.read_plist("Users/User/Library/Preferences/.GlobalPreferences.plist"), {
            "AppleLanguages": ["zh-Hans"], "AppleLocale": "zh_CN", "UnrelatedUser": 42,
        })
        self.assertEqual(self.read_plist("Library/Preferences/com.apple.timezone.auto.plist"), {
            "Active": False, "Other": "preserve",
        })
        self.assertIn((user_pref, 501, 20), self.ownership)
        self.assertIn((self.mount / "Library/Preferences/.GlobalPreferences.plist", 0, 0), self.ownership)

    @unittest.skipIf(os.name == "nt", "requires real POSIX symlink support")
    def test_replaces_only_localtime_link(self):
        outside = self.base / "host-zoneinfo"
        outside.write_text("host stays unchanged", encoding="utf-8")
        link = self.mount / "private/etc/localtime"
        link.parent.mkdir(parents=True)
        link.symlink_to(outside)

        self.wrapper.customize_seed(self.mount, "User")

        self.assertEqual(os.readlink(link), "/var/db/timezone/zoneinfo/Asia/Shanghai")
        self.assertEqual(outside.read_text(encoding="utf-8"), "host stays unchanged")

    def test_writes_password_free_build_metadata(self):
        with mock.patch.dict(os.environ, {"UNIXNU_LAB_PASSWORD": "DO-NOT-COPY-THIS-SECRET"}):
            self.wrapper.customize_seed(self.mount, "User")
        metadata = self.read_plist("Library/Preferences/org.unixnu.build.plist")
        self.assertEqual(metadata, {"InternalBuildVersion": "V0.1.0", "Device": "sheng", "User": "User"})
        self.assertNotIn("password", json.dumps(metadata).lower())
        self.assertNotIn(b"DO-NOT-COPY-THIS-SECRET", (self.mount / "Library/Preferences/org.unixnu.build.plist").read_bytes())

    @unittest.skipIf(os.name == "nt", "requires real POSIX symlink support")
    def test_rejects_parent_and_plist_symlinks_without_touching_host(self):
        for dangerous in ("Library", "system-plist", "user-preferences", "timezone-parent"):
            with self.subTest(dangerous=dangerous):
                mount = self.base / dangerous
                mount.mkdir()
                outside = self.base / (dangerous + "-outside")
                outside.mkdir()
                host = outside / "host.plist"
                host.write_bytes(plistlib.dumps({"Host": "unchanged"}))
                before = host.read_bytes()
                if dangerous == "Library":
                    (mount / "Library").symlink_to(outside, target_is_directory=True)
                elif dangerous == "system-plist":
                    preferences = mount / "Library/Preferences"
                    preferences.mkdir(parents=True)
                    (preferences / ".GlobalPreferences.plist").symlink_to(host)
                elif dangerous == "user-preferences":
                    user = mount / "Users/User/Library"
                    user.mkdir(parents=True)
                    (user / "Preferences").symlink_to(outside, target_is_directory=True)
                else:
                    (mount / "private").mkdir()
                    (mount / "private/etc").symlink_to(outside, target_is_directory=True)
                with self.assertRaises((ValueError, OSError)):
                    self.wrapper.customize_seed(mount, "User")
                self.assertEqual(host.read_bytes(), before)
                self.assertEqual(sorted(p.name for p in outside.iterdir()), ["host.plist"])

    def test_rejects_traversal_account(self):
        with self.assertRaises(ValueError):
            self.wrapper.customize_seed(self.mount, "../escape")
        self.assertEqual(list(self.mount.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "requires real POSIX symlink support")
    def test_rejects_symlink_mount(self):
        alias = self.base / "mount-alias"
        alias.symlink_to(self.mount, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.wrapper.customize_seed(alias, "User")
        self.assertEqual(list(self.mount.iterdir()), [])

    def test_replaces_hardlinked_plist_without_modifying_external_inode(self):
        outside = self.base / "host.plist"
        before = plistlib.dumps({"Host": "unchanged"})
        outside.write_bytes(before)
        preferences = self.mount / "Library/Preferences"
        preferences.mkdir(parents=True)
        target = preferences / ".GlobalPreferences.plist"
        target.hardlink_to(outside)
        self.wrapper.customize_seed(self.mount, "User")
        self.assertEqual(outside.read_bytes(), before)
        self.assertEqual(self.read_plist("Library/Preferences/.GlobalPreferences.plist")["AppleLanguages"], ["zh-Hans"])

    def test_hook_loads_upstream_and_preserves_original_cli_options(self):
        core = self.base / "UniXNU"
        scripts = core / "scripts"
        scripts.mkdir(parents=True)
        # The fake upstream creates a marker first, so customization cannot hide a skipped call.
        (scripts / "make-macos-data-seed.py").write_text(
            "from pathlib import Path\nimport json, os, sys\n"
            "def add_home(template, mount, name, uid=501, gid=20):\n"
            "    home = Path(mount) / 'Users' / name\n"
            "    home.mkdir(parents=True)\n"
            "    (home / 'from-upstream').write_text('created first')\n"
            "def main():\n"
            "    mount = Path(os.environ['TEST_DATA_MOUNT'])\n"
            "    (mount / 'argv.json').write_text(json.dumps(sys.argv[1:]))\n"
            "    add_home(None, mount, 'User')\n",
            encoding="utf-8",
        )
        original_path = list(sys.path)
        self.addCleanup(lambda: sys.path.__setitem__(slice(None), original_path))
        options = ["--skip-setup", "--auto-login", "--user-stdin"]
        with mock.patch.dict(os.environ, {"UNIXNU_ROOT": str(core), "TEST_DATA_MOUNT": str(self.mount)}), \
             mock.patch.object(sys, "argv", [str(SCRIPT), *options]):
            self.wrapper.main()
        self.assertEqual(json.loads((self.mount / "argv.json").read_text()), options)
        self.assertEqual((self.mount / "Users/User/from-upstream").read_text(), "created first")
        self.assertEqual(self.read_plist("Users/User/Library/Preferences/.GlobalPreferences.plist")["AppleLanguages"], ["zh-Hans"])


if __name__ == "__main__":
    unittest.main()

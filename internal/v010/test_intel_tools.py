"""Small local checks; no network access or tool installation."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
HELPER = HERE / 'install-intel-tools.sh'
BASH = shutil.which('bash') or (r'C:\Program Files\Git\bin\bash.exe' if os.name == 'nt' else None)


@unittest.skipUnless(BASH, 'Bash is required')
class IntelToolsTests(unittest.TestCase):
    def shell(self, body, *args, env=None):
        self.assertTrue(HELPER.is_file(), 'Intel tool helper is not implemented')
        portable_path = 'export PATH="/usr/bin:/usr/bin/core_perl:$PATH"; ' if os.name == 'nt' else ''
        return subprocess.run([BASH, '-c', portable_path + 'source "$1"; shift; ' + body, 'test', HELPER.as_posix(),
                               *map(lambda p: Path(p).as_posix(), args)],
                              env=os.environ | (env or {}), text=True, capture_output=True)

    def llvm_fixture(self, root, version):
        prefix = root / 'llvm@20'
        (prefix / 'bin').mkdir(parents=True)
        for name in ('clang', 'llvm-lib', 'llvm-rc', 'llvm-nm', 'llvm-objcopy'):
            tool = prefix / 'bin' / name
            tool.write_text(f'#!/bin/bash\necho "LLVM version {version}"\n', encoding='utf-8')
            tool.chmod(0o755)
        return prefix

    def test_missing_llvm_fails_before_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.shell('require_llvm20 "$1"', Path(tmp) / 'missing')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('LLVM 20', result.stderr)

    def test_llvm20_accepts_and_other_major_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = self.llvm_fixture(Path(tmp), '20.1.8')
            self.assertEqual(self.shell('require_llvm20 "$1"', prefix).returncode, 0)
            (prefix / 'bin/clang').write_text('#!/bin/bash\necho "LLVM version 23.1.8"\n')
            result = self.shell('require_llvm20 "$1"', prefix)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('20.1.8', result.stderr)

    def test_brew_shim_maps_only_exact_prefix_queries(self):
        with tempfile.TemporaryDirectory(prefix='tool fixture ') as tmp:
            base = Path(tmp)
            real = base / 'real brew'
            real.write_text('#!/bin/bash\nprintf "forward<%s>\\n" "$@"\n')
            real.chmod(0o755)
            shim, llvm, lld = base / 'brew', base / 'LLVM 20', base / 'LLD 20'
            result = self.shell('write_brew_shim "$1" "$2" "$3" "$4"; '
                                '"$1" --prefix llvm; "$1" --prefix lld; '
                                '"$1" --prefix openssl@3; "$1" --prefix llvm extra',
                                shim, real, llvm, lld)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = result.stdout.splitlines()
            self.assertEqual(lines[:2], [llvm.as_posix(), lld.as_posix()])
            self.assertEqual(lines[2:], ['forward<--prefix>', 'forward<openssl@3>',
                                         'forward<--prefix>', 'forward<llvm>', 'forward<extra>'])

    def test_bad_download_checksum_is_never_extracted(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            archive = base / 'fixture.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                info = tarfile.TarInfo('extracted-marker')
                info.size = 4
                tar.addfile(info, io.BytesIO(b'test'))
            destination = base / 'downloads'
            destination.mkdir()
            fake = 'deps="$(cd "$1" && pwd)"; curl() { command cp "$SOURCE_ARCHIVE" "${@: -1}"; }; '
            result = self.shell(fake + 'fetch fixture.tar.gz "' + '0' * 64 + '" https://example.invalid/test',
                                destination, env={'SOURCE_ARCHIVE': archive.as_posix()})
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((destination / 'extracted-marker').exists())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            result = self.shell(fake + f'fetch fixture.tar.gz {digest} https://example.invalid/test',
                                destination, env={'SOURCE_ARCHIVE': archive.as_posix()})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((destination / 'extracted-marker').read_bytes(), b'test')

    def test_bison_wrapper_scopes_its_relocated_skeleton_path(self):
        with tempfile.TemporaryDirectory(prefix='bison fixture ') as tmp:
            base = Path(tmp)
            prefix = base / 'bison'
            (prefix / 'bin').mkdir(parents=True)
            binary = prefix / 'bin/bison'
            binary.write_text('#!/bin/bash\nprintf "%s|%s\\n" "$BISON_PKGDATADIR" "$1"\n')
            binary.chmod(0o755)
            wrapper = base / 'wrapper'
            result = self.shell('write_bison_wrapper "$1" "$2"; "$1" "grammar with spaces.y"; '
                                'printf "%s\\n" "$BISON_PKGDATADIR"', wrapper, prefix,
                                env={'BISON_PKGDATADIR': 'parent-value'})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [f'{prefix.as_posix()}/share/bison|grammar with spaces.y', 'parent-value'])


if __name__ == '__main__':
    unittest.main()

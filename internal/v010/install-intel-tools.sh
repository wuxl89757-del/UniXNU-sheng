#!/usr/bin/env bash
# Intel Homebrew no longer publishes new bottles. Never build LLVM/Rust via brew.
set -euo pipefail

require_llvm20() {
  local prefix="$1" name
  for name in clang llvm-lib llvm-rc llvm-nm llvm-objcopy; do
    test -x "$prefix/bin/$name" || { echo "Missing runner LLVM 20 tool: $prefix/bin/$name" >&2; return 1; }
  done
  for name in clang llvm-nm llvm-objcopy; do
    "$prefix/bin/$name" --version | grep -Eq 'version 20\.1\.8([[:space:]]|$)' || {
      echo "Runner LLVM 20.1.8 is required; refusing another compiler version" >&2; return 1;
    }
  done
}

fetch() {
  local path="$1" digest="$2" url="$3"
  shift 3
  echo "Fetching pinned $path"
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 20 \
    --max-time 180 "$@" "$url" -o "$deps/$path"
  echo "$digest  $deps/$path" | shasum -a 256 -c -
  tar -xf "$deps/$path" -C "$deps"
}

bottle() {
  fetch "$1.tar.gz" "$2" "https://ghcr.io/v2/homebrew/core/$3/blobs/sha256:$2" \
    -H 'Authorization: Bearer QQ=='
}

write_brew_shim() {
  local destination="$1" real="$2" llvm="$3" lld="$4"
  {
    printf '#!/bin/bash\n'
    printf 'if [[ "$#" == 2 && "$1" == --prefix && "$2" == llvm ]]; then\n  printf "%%s\\n" %q\n' "$llvm"
    printf 'elif [[ "$#" == 2 && "$1" == --prefix && "$2" == lld ]]; then\n  printf "%%s\\n" %q\n' "$lld"
    printf 'else\n  exec %q "$@"\nfi\n' "$real"
  } > "$destination"
  chmod +x "$destination"
}

write_bison_wrapper() {
  {
    printf '#!/bin/bash\n'
    printf 'export BISON_PKGDATADIR=%q\nexec %q "$@"\n' "$2/share/bison" "$2/bin/bison"
  } > "$1"
  chmod +x "$1"
}

have_tools() {
  local name
  for name in "$@"; do command -v "$name" >/dev/null || return 1; done
}

main() {
  local LLVM_PREFIX=/usr/local/opt/llvm@20
  require_llvm20 "$LLVM_PREFIX"
  if [[ "${1:-}" == --check-llvm ]]; then return; fi
  [[ "$(uname -s)" == Darwin && "$(uname -m)" == x86_64 ]] || {
    echo 'This helper requires the standard Intel macOS runner' >&2; return 1;
  }
  export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_UPGRADE=1
  export HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
  local real_brew
  real_brew=$(command -v brew)
  for name in cmake ninja rustup pkgconf zstd; do
    command -v "$name" >/dev/null || { echo "Required preinstalled tool missing: $name" >&2; return 1; }
  done
  local openssl_prefix zstd_prefix
  openssl_prefix=$("$real_brew" --prefix openssl@3)
  zstd_prefix=$("$real_brew" --prefix zstd)
  test -f "$openssl_prefix/include/openssl/ssl.h"
  test -f "$zstd_prefix/lib/libzstd.1.dylib"
  "$real_brew" list --versions llvm@20 cmake ninja pkgconf zstd openssl@3
  local deps="$RUNNER_TEMP/intel-deps" tools="$BUILD_ROOT/llvm-utils"
  mkdir -p "$deps/bin" "$tools" "$BUILD_ROOT/uefi-toolchain"
  export PATH="$deps/bin:$HOME/.cargo/bin:$PATH"
  unset BISON_PKGDATADIR

  # Official Homebrew Sonoma bottle; digest independently recorded by Formula JSON API.
  bottle lld d4a01c675382bd918542b3a035a8731dd338c94cf1d67769fa2aa5cc84ef4a15 lld/20
  local LLD_PREFIX="$deps/lld@20/20.1.8" binary
  test -f "$LLVM_PREFIX/lib/libLLVM.dylib"
  for binary in "$LLD_PREFIX/bin/lld" "$LLD_PREFIX"/lib/liblld*.dylib; do
    chmod u+w "$binary"
    local flags=(-change '@@HOMEBREW_PREFIX@@/opt/llvm@20/lib/libLLVM.dylib' "$LLVM_PREFIX/lib/libLLVM.dylib")
    [[ "$binary" != *.dylib ]] || flags+=(-id "@rpath/$(basename "$binary")")
    [[ "$binary" != */liblldELF.dylib ]] || flags+=(-change '@@HOMEBREW_PREFIX@@/opt/zstd/lib/libzstd.1.dylib' "$zstd_prefix/lib/libzstd.1.dylib")
    install_name_tool "${flags[@]}" "$binary"
  done
  python3 - "$LLD_PREFIX" "$LLVM_PREFIX" "$zstd_prefix" <<'PY'
import pathlib, subprocess, sys
lld, llvm, zstd = map(pathlib.Path, sys.argv[1:])
for binary in [lld / 'bin/lld', *sorted((lld / 'lib').glob('liblld*.dylib'))]:
    output = subprocess.check_output(['otool', '-L', str(binary)], text=True)
    print(output, end='')
    for line in output.splitlines()[1:]:
        dependency = line.strip().split(' (', 1)[0]
        if dependency.startswith(('/usr/lib/', '/System/Library/')):
            continue  # System libraries may reside only in the dyld shared cache.
        resolved = lld / 'lib' / dependency.removeprefix('@rpath/') if dependency.startswith('@rpath/') else pathlib.Path(dependency)
        if not resolved.is_file() or not any(resolved.is_relative_to(root) for root in (lld, llvm, zstd)):
            raise SystemExit(f'Unexpected or missing LLD dependency: {dependency}')
PY
  "$LLD_PREFIX/bin/lld-link" --version | grep -F '20.1.8'
  "$LLD_PREFIX/bin/ld.lld" --version | grep -F '20.1.8'

  # Keep Xcode clang on PATH; expose only the paired LLVM 20 utility executables.
  for binary in "$LLVM_PREFIX"/bin/llvm-*; do
    [[ ! -x "$binary" ]] || ln -sf "$binary" "$tools/$(basename "$binary")"
  done
  write_brew_shim "$tools/brew" "$real_brew" "$LLVM_PREFIX" "$LLD_PREFIX"
  export PATH="$tools:$LLD_PREFIX/bin:$PATH"
  local BISON_PREFIX
  BISON_PREFIX=$("$real_brew" --prefix bison 2>/dev/null || true)
  if [[ ! -x "$BISON_PREFIX/bin/bison" ]] || ! "$BISON_PREFIX/bin/bison" --version | head -n 1 | grep -Eq '3\.(8|9)|[4-9]\.'; then
    bottle bison cadf52c2fd93ef340f01a36a8468b8725f5218ee6c62773b3838b8c01c862c9b bison
    BISON_PREFIX="$deps/bison/3.8.2"
  fi
  test -d "$BISON_PREFIX/share/bison"
  # Scope relocated skeleton data to this bison only; Xcode's bison keeps its own data.
  write_bison_wrapper "$deps/bin/bison" "$BISON_PREFIX"
  python3 - "$deps" <<'PY'
import pathlib, subprocess, sys, tempfile
with tempfile.TemporaryDirectory(prefix='bison-probe-', dir=sys.argv[1]) as temporary:
    root = pathlib.Path(temporary)
    grammar = root / 'probe.y'
    grammar.write_text('%token NUMBER\n%%\ninput: NUMBER ;\n%%\n')
    xcode = subprocess.check_output(['xcrun', '--find', 'bison'], text=True).strip()
    for name, binary in [('homebrew', 'bison'), ('xcode', xcode)]:
        output = root / (name + '.c')
        subprocess.run([binary, '-o', str(output), str(grammar)], check=True)
        if not output.is_file() or not output.stat().st_size:
            raise SystemExit(f'{name} Bison did not produce a parser')
print('Homebrew and Xcode Bison parser-generation probes passed')
PY
  if ! have_tools unifdef; then
    bottle unifdef 20af4f3b948e04fda28c60eb66b3f8b641073d2b4f84ecc54c0df4172961484f unifdef
    export PATH="$deps/unifdef/2.12/bin:$PATH"
  fi
  if ! have_tools glslangValidator; then
    fetch glslang.tar.gz acda3719606175cb4617ef6b510ddf5048d46b9106c7c4482c377b176cb43972 \
      https://github.com/KhronosGroup/glslang/releases/download/16.7.0/glslang-16.7.0-macos-universal-release.tar.gz
  fi
  if ! have_tools ipsw; then
    fetch ipsw.tar.gz cbc5001c15b015cfa3c944d480aba0c13efcf80a9b331255f98a99df6e80bb3a \
      https://github.com/blacktop/ipsw/releases/download/v3.1.763/ipsw_3.1.763_macOS_x86_64_extras.tar.gz
    install -m 755 "$deps/ipsw" "$deps/bin/ipsw"
  fi
  if ! have_tools dtc fdtget fdtput; then
    fetch dtc.tar.xz 23526015a6f1550e0541a53fe7acea1b5a11e3697cdf3a3bdc076abc38f6045d \
      https://mirrors.edge.kernel.org/pub/software/utils/dtc/dtc-1.8.1.tar.xz
    (
      cd "$deps/dtc-1.8.1"
      BISON_PKGDATADIR="$BISON_PREFIX/share/bison" make -j3 NO_YAML=1 NO_VALGRIND=1 \
        LIBFDT_dep=libfdt/libfdt.a EXTRA_CFLAGS=-Wno-error dtc fdtget fdtput fdtoverlay
      install -m 755 dtc fdtget fdtput fdtoverlay "$deps/bin/"
    )
  fi
  if ! have_tools mformat mcopy mmd; then
    fetch mtools.tar.gz 7f078accae7551c6b3a316ccd8296357329f7bbbc09583dcd1a2bbaeb081a7a4 \
      https://ftp.gnu.org/gnu/mtools/mtools-4.0.50.tar.gz
    (cd "$deps/mtools-4.0.50"; ./configure --prefix="$deps" --disable-floppyd --without-x; make -j3 mtools; make install-links)
  fi

  local toolchain="$BUILD_ROOT/uefi-toolchain" name
  for name in clang llvm-lib llvm-rc llvm-nm llvm-objcopy; do ln -sf "$LLVM_PREFIX/bin/$name" "$toolchain/$name"; done
  ln -sf "$LLD_PREFIX/bin/lld-link" "$toolchain/lld-link"
  echo "CLANG_BIN=$toolchain/" >> "$GITHUB_ENV"
  # Persist the same order used above, without any LLVM clang directory.
  for binary in "$deps/bin" "$HOME/.cargo/bin" "$tools" "$LLD_PREFIX/bin" "$deps/unifdef/2.12/bin"; do
    [[ ! -d "$binary" ]] || echo "$binary" >> "$GITHUB_PATH"
  done
  rustup toolchain install 1.98.0 --profile minimal --component rust-src
  rustup default 1.98.0
  xcodebuild -version
  xcrun --find clang
  xcrun --sdk iphoneos --show-sdk-version
  python3 --version
  rustup --version
  rustc --version
  cmake --version | head -n 1
  ninja --version
  pkgconf --version
  zstd --version
  "$openssl_prefix/bin/openssl" version
  bison --version | head -n 1
  unifdef -V
  glslangValidator --version
  ipsw version
  dtc --version
  mformat -V
  for name in clang xcodebuild make git ninja cmake dtc fdtget fdtput aea compression_tool \
      mformat mcopy mmd ipsw unifdef zstd rustup glslangValidator llvm-nm llvm-objcopy ld.lld; do
    command -v "$name" >/dev/null || { echo "Missing final tool: $name" >&2; return 1; }
  done
  printf 'int probe(void) { return 0; }\n' | xcrun --sdk macosx clang -target arm64e-apple-macos27.0 -x c -c - -o "$deps/probe-arm64e.o"
  llvm-objcopy "$deps/probe-arm64e.o" "$deps/probe-arm64e-copy.o"
  printf '.text\n.globl _start\n_start:\n  ret\n' > "$deps/probe.S"
  xcrun clang --target=aarch64-none-elf -c "$deps/probe.S" -o "$deps/probe.o"
  ld.lld -Ttext=0x40080000 -e _start "$deps/probe.o" -o "$deps/probe.elf"
  llvm-nm "$deps/probe.elf" | grep -F '_start'
  llvm-objcopy -O binary -j .text "$deps/probe.elf" "$deps/probe.bin"
  (
    cd "$deps"
    printf '/dts-v1/;\n/ { };\n' | dtc -I dts -O dtb -o probe.dtb
    fdtput -c probe.dtb /test
    fdtget -l probe.dtb / | grep -Fx test
    export MTOOLS_SKIP_CHECK=1
    mformat -C -F -T 131072 -v PROBE -i probe.fat ::
    mcopy -i probe.fat -s -Q -m probe.bin ::/
    mcopy -i probe.fat ::/probe.bin roundtrip.bin
    cmp probe.bin roundtrip.bin
  )
  echo 'Intel tools ready; LLVM/Rust Homebrew installation and upgrades were not requested.'
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi

# Internal V0.1.0 fresh image CI

Deploy this directory as `device/internal/v010` and the companion workflow as
`.github/workflows/internal-v010.yml` on the user's fork branch based on device
tag v1.0.0. Run `bash device/internal/v010/ci-build.sh` on the macOS runner.

This is a fresh source build. No previous GitHub Actions kernel, boot, payload,
root or Data image is downloaded or reused, and no Mac's previous installation
data is an input. The three root windows are extracted from the selected official
Apple IPSW through upstream range/member access, then exported through upstream
`image_size` and `disk_blocks`. A preexisting raw-window cache or completed build
artifact is rejected. Release provenance records `fresh_build=true` and
`history_artifacts_used=false`, source revisions, the official IPSW URL/build,
origin records, and artifact hashes.
Before runtime edits, committed device changes from the v1.0.0 base are limited
to `internal/v010/**` and `.github/workflows/internal-v010.yml`; unexpected device
code or board changes stop the build.

Required environment:

- `BUILD_ROOT`: GitHub workspace; `UNIXNU_ROOT`: its `UniXNU` checkout.
- `DEVICE_ROOT`: its `device` checkout; `UEFI_ROOT`: its `uefi-sheng` checkout.
- `OUTPUT_DIR`: new directory below the workspace, normally
  `release/UniXNU-V0.1.0`.
- `UNIXNU_LAB_USER=User`; a nonempty `UNIXNU_LAB_PASSWORD` repository secret.

The workflow prepares the pinned source checkouts/submodules, Xcode SDK/tools,
OpenSSL 3, UEFI clang tools and upstream build dependencies. Standard upstream
fetch, firmware extraction and package implementations perform the remaining
downloads and compilation. Missing inputs fail the build. There is one complete
package build, preserving the kernel/runtime GPU ABI records.

The orchestration removes the password from all child environments and passes
account JSON only to the two privileged seed processes through stdin. It creates
a fresh 3 GiB seed, expands it to exactly 749467791360 bytes while preserving its
new Data UUID, and verifies the actual final `runtime/inputs.json` seed. It does
not enable automatic login. Root policies use the existing upstream C verifier
and one installation owner key; final root verification reads the complete image.
Captured command failures retain the stage, exit status and a filtered diagnostic
tail. Passwords, ShadowHash material and private-key diagnostics are withheld.
OS renaming queries the global read-only APFS list, then selects exactly one
container whose physical store matches this image's own attachment. Only its
unique original volume UUID may be renamed; host volumes with the same name or
UUID and ambiguous container/volume matches are rejected or ignored as appropriate.

The 16GB selection is checked against the actual firmware FD's
`fd.parents[1]/.unixnu-defines.json`, which must contain `SHENG_RAM_GB="16"`.
The actual payload arguments retain automatic high-bank selection and may not
contain a physical-memory cap or `hw.memsize` override. A specified kernel
`MAX_CPUS` must be at least eight. The firmware stamp/hash and these checks are
staged as memory evidence; upstream reserved regions are retained. This verifies
build configuration without inventing a physical-memory measurement.

The GPT target is strictly `macos`, with no Android `userdata` fallback. The
previously observed macOS capacity is 768172097536 bytes; Android's existing
274878693376-byte userdata partition is preserved. Any `fastboot flash macos`
text appears only as release metadata. There is no SSH, device, flashing or
repartition step.

To limit disk usage, each validated raw export is moved into its upstream raw
cache name. Only newly generated, verified official AEA/UDIF source files at
their recorded cache paths are then removed; JSON origin evidence stays. The
final root image is moved into staging after readback instead of copied. Sparse
expanded Data images and installation owner keys stay outside the release.

Output uses an explicit artifact allowlist. Every package/runtime recorded hash
is checked, every staged file is hashed, and `SHA256SUMS` is read back. The unique
completion marker, `BUILD-VERIFIED.json`, is written atomically last and contains
`internal_build_version="V0.1.0"` and `all_checks_passed=true`. The workflow uploads
only that verified release directory. Readiness metadata is not an additional
boot or hardware qualification: `hardware_boot_tested=false` remains explicit.

Local validation on Windows:

```text
python -m unittest discover -s work/ci-v010 -p "test_*.py" -v
50 tests, no failures, 3 POSIX symlink tests skipped on Windows.
bash -n work/ci-v010/ci-build.sh
Python AST syntax checks for the bundled Python files.
```

The macOS hdiutil/diskutil flow, C host tests/signature verification, full source
compilation and an actual GitHub Actions run have not been executed locally.
They remain required CI validation; this directory contains prepared build code,
not a claim that image artifacts already exist.

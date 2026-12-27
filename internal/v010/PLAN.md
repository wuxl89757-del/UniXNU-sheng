# Internal V0.1.0 CI implementation plan

Goal: build fresh macOS images with the upstream tools, verify the actual final
inputs, and assemble a public artifact directory only after all checks pass.

- Add stdlib tests for TOML overlays, scoped child environments, patch reuse,
  storage geometry, runtime input binding and the final artifact hash gate.
- Add portable support functions, then the macOS orchestration entry point.
- Bundle the existing seed/root verifiers and two reviewed local patches.
- Run the portable tests and shell/Python syntax checks locally. macOS image
  operations, C verification, compilation and a real Actions run remain pending.

Constraints: fixed source revisions; one package build; exact macos GPT target;
fresh User seed; credentials only through JSON stdin; no device, SSH, flashing
or repartition commands; allowlisted public evidence; final BUILD-VERIFIED.json marker only
after checksums pass. The companion workflow owns dependency installation.

# g-0s-forge & g-0s-uefi-stub

`g-0s-forge` is the 0SFS binary composer, Ed25519 image signer/packer, local static HTTP package server (`serve`), and automated Tier 0–4 verification runner for `g-0s` (Good-OS).

`g-0s-uefi-stub` is a minimal `#![no_std]` UEFI application (`aarch64-unknown-uefi` and `x86_64-unknown-uefi`) that loads `\EFI\G-0S\G-0S.IMG`, verifies its SHA-256 + Ed25519 signature and `ABI_SCHEMA_HASH`, maps the kernel ELF64 `PT_LOAD` segments, populates the frozen `BootInfo` struct, exits UEFI Boot Services, and jumps to `kernel_main`.

## Commands

```bash
g-0s-forge test --tier 0
g-0s-forge test --tier 1
g-0s-forge test --tier 2
g-0s-forge test --tier 3a
g-0s-forge test --tier 3b
g-0s-forge publish --root ~/gh/g-0s/g-0s.github.io
g-0s-forge serve --root ~/gh/g-0s/g-0s.github.io --port 8787
g-0s-forge run --profile profiles/sbm-recovery.toml
```

Licensed under AGPL-3.0.

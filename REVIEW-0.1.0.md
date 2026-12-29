# Pre-release expert + red-team review (0.1.0)

Panel roles applied before publishing: firmware/ACPI-EFI interface,
block-device/dmsetup correctness, exFAT filesystem parsing, parser
security (crafted/corrupt inputs, root-run tool), CLI compatibility with
upstream, licensing, and packaging/release hygiene. Adversarial stance:
every length, count, offset and string from firmware or a dump file is
treated as hostile; every read can be short; every device name can lie.

## Findings fixed during review

- Rust exFAT: crafted boot sector could force a gigantic cluster
  allocation — cluster size now capped at the exFAT spec maximum
  (32 MiB) and cluster heap validated against volume length.
- Rust exFAT: directory entry set claiming more secondaries than exist
  could index out of bounds — bounds check corrected, regression test added.
- Blood: `Fs.read` on a non-regular file (e.g. `--from-file /dev/zero`)
  would never reach EOF — reads now stat-guarded to regular files with a
  64 MiB cap. Disk-size `sectors * 512` overflow guarded.
- Both: memory-dump scan bounded to 16 MiB so crafted dumps cannot make
  the GUID+checksum scan pathological.

## Adversarial testing performed

- 3,600 mutated-input runs (param/ACPI/location dumps × `-c`, `-l --json`,
  `-L` × both editions): no crashes, no timeouts, exit codes only 0-4,
  JSON always parseable on success, `-L` output always pure dmsetup lines.
- 400 mutated exFAT partition images through the Rust fallback: no
  crashes or timeouts.
- Synthetic fixture end-to-end (fake sysfs/dev, ACPI/EFI/raw dumps,
  ambiguous-disk refusal, exFAT fallback) for both editions.
- Unit tests: Rust 9, Blood 5 (parsing, validation, dmsetup math,
  partition naming, sanitisation, exFAT synthetic partition).

## Residual risks (accepted, documented in README)

- Not tested on a real Ventoy-booted machine; layout-identical synthetic
  fixtures only.
- Blood edition: no /dev/mem scan or exFAT walk (Blood 0.0.26 stdlib has
  no seek/pread); disk matched by size with ambiguity refusal.
- Windows upstream features (-m/-i) not implemented in either edition.
- Live sources normally require root, as upstream.

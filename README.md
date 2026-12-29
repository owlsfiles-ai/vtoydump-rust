# vtoydump-rust

Clean-room Rust rewrite of [ventoy/vtoydump](https://github.com/ventoy/vtoydump)
(the "Ventoy Compatible" helper), Linux side. No upstream code was copied —
only the public runtime-data layout (GUID, field offsets, sector units) is
reproduced so the tool can read what Ventoy publishes to the booted OS.
Upstream reference: master @ `79d58b4` (2022-02-03), GPL-3.0-or-later.
This rewrite is also **GPL-3.0-or-later**.

> إعادة كتابة نظيفة من الصفر بلغة Rust لأداة vtoydump (جانب لينكس): تعرض
> بيانات تشغيل Ventoy وجدول مواقع صورة الإقلاع بصيغة dmsetup، مع إصلاحات
> أمان وابتكارات (JSON وتحليل ملفات دون اتصال). مرخّصة GPL-3.0-or-later.

## What it does

After booting an image through Ventoy, run (usually as root):

```sh
vtoydump-rust        # runtime data: disk, partition, filesystem, image
vtoydump-rust -l     # + image location table
vtoydump-rust -L     # only the dmsetup linear table
vtoydump-rust -c     # exit 0 iff Ventoy runtime data exists
vtoydump-rust -v     # verbose diagnostics on stderr
```

Runtime data is read, in order, from the ACPI `VTOY` table, the EFI
variable `VentoyOsParam`, or (legacy BIOS) a guarded `/dev/mem` scan.
The image location comes from physical memory, the ACPI table, or — as a
fallback — an original read-only exFAT parser that maps the image file's
cluster chain on the Ventoy partition.

## New in this rewrite

- `--json` machine-readable output (runtime data, regions, dmsetup lines,
  warnings).
- `--from-file FILE` offline analysis of a dump: ACPI VTOY table, EFI
  variable, raw 512-byte block, or a memory dump containing the block.
- `--location-file FILE`, `--disk NAME` override, `--sys-root`/`--dev-root`
  (containers and tests), `--no-phymem`.
- Distinct exit codes: 0 ok, 1 runtime data not found, 2 usage,
  3 disk not found/ambiguous, 4 image location unavailable.
- `scripts/make_fixture.py` generates a synthetic Ventoy boot fixture
  (fake sysfs/dev + dumps) for testing without a Ventoy disk.

## Fixes vs upstream

- Region count is validated against the actual buffer length (upstream
  trusted it and could read out of bounds); sector sizes must be sane
  powers of two (upstream divided by `disk_sector_size` unchecked).
- Checked arithmetic everywhere: no offset underflow when a region starts
  before the partition, no unchecked multiplication.
- exFAT fallback: device name no longer duplicated (`/dev/sda11`), and
  partition-relative offsets are no longer shifted by the partition start
  a second time. The final partial 2048-byte sector is rounded up instead
  of truncated.
- Physical-memory scan never reads past the mapped window (upstream
  checked a 512-byte struct at offsets up to the window end).
- Disk identification falls back to the GUID/signature scan even when a
  unique size match has a mismatched identity (upstream gave up), scans in
  deterministic order, and names partitions by the digit rule
  (`nvme0n1p1`, `mmcblk0p1`, `loop0p1`, `sda1`) instead of substring tests.
- All reads are length-checked; the image path is sanitised against
  terminal-escape/bidi spoofing; sanity warnings (gap/overlap regions,
  coverage vs image size, …) are reported with `-v` / in JSON.

## Build & test

```sh
cargo build --release
cargo test --release
python3 scripts/make_fixture.py /tmp/vtoy-fixture
./target/release/vtoydump-rust -l --from-file /tmp/vtoy-fixture/acpi.bin \
    --sys-root /tmp/vtoy-fixture/sys --dev-root /tmp/vtoy-fixture/dev
```

## Limits (honest)

- Linux x86_64 release binary (glibc, dynamically linked); source is
  portable Rust with no dependencies.
- Windows features of upstream (`-m` ISO mount, `-i` driver load) are not
  implemented — this is the Linux tool, like upstream's Linux build.
- Not yet tested on a real Ventoy-booted machine (no such hardware in the
  build environment); tested against synthetic fixtures byte-identical in
  layout to the documented structures, plus a synthetic exFAT partition.
  Reports from real Ventoy boots are very welcome.
- Reading the live sources normally needs root, exactly like upstream.

A sibling Blood-language edition lives at
<https://github.com/owlsfiles-ai/vtoydump-blood>.

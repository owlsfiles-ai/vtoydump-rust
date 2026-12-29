// vtoydump-rust — clean-room rewrite of ventoy/vtoydump (Linux side).
//
// Original project: https://github.com/ventoy/vtoydump (GPL-3.0-or-later,
// last upstream commit 2022-02-03). No upstream code was copied; only the
// on-the-wire runtime-data layout (a public interoperability interface:
// GUID, field offsets, sector units) is reproduced so the tool can read
// data Ventoy itself publishes to the booted OS. All logic here is new.
//
// What it does: after booting an image through Ventoy, the OS can learn
// which disk/partition/image was booted and where the image file's extents
// lie on disk. Sources, in order: ACPI "VTOY" table, EFI variable
// VentoyOsParam, legacy-BIOS physical memory scan. Output is the classic
// runtime-data report and/or a dmsetup linear table for the image.
//
// Fixes vs upstream (see README): bounded reads everywhere, region-count
// vs buffer-length validation, division-by-zero / overflow / underflow
// guards, disk-identification fallback, partition naming for any disk
// ending in a digit, exFAT-fallback offsets no longer double-subtracted
// (and device name no longer duplicated), terminal-escape sanitisation of
// the image path, deterministic disk scan, distinct exit codes.
// Additions: --json, --from-file/--location-file (offline analysis),
// --disk override, --sys-root/--dev-root (containers/tests), --no-phymem.

use std::env;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::exit;

const VERSION: &str = "0.1.0";
const PARAM_LEN: usize = 512;
const ACPI_HDR_LEN: usize = 36;
const LOC_HDR_LEN: usize = 28;
const REGION_LEN: usize = 16;
const MAX_LOCATION_LEN: u64 = 16 * 1024 * 1024;
const MAX_REGIONS: u32 = 1_000_000;
/// Ventoy GUID {77772020-2e77-6576-6e74-6f792e6e6574} in stored byte order.
const VENTOY_GUID: [u8; 16] = [
    0x20, 0x20, 0x77, 0x77, 0x77, 0x2e, 0x76, 0x65, 0x6e, 0x74, 0x6f, 0x79, 0x2e, 0x6e, 0x65, 0x74,
];
const EFIVAR_NAME: &str = "VentoyOsParam-77772020-2e77-6576-6e74-6f792e6e6574";
const FS_TYPES: [&str; 6] = ["exfat", "ntfs", "ext", "xfs", "udf", "fat"];

#[derive(Clone, Debug, PartialEq)]
struct OsParam {
    disk_guid: [u8; 16],
    disk_size: u64,
    part_id: u16,
    part_type: u16,
    img_path: String,
    img_size: u64,
    loc_addr: u64,
    loc_len: u32,
    disk_signature: [u8; 4],
}

#[derive(Clone, Debug, PartialEq)]
struct Region {
    image_sector_count: u32, // in image_sector_size units
    image_start_sector: u32, // in image_sector_size units
    disk_start_sector: u64,  // in disk_sector_size units
}

#[derive(Clone, Debug)]
struct Location {
    image_sector_size: u32,
    disk_sector_size: u32,
    regions: Vec<Region>,
    /// true when disk_start_sector is already partition-relative (exFAT
    /// fallback); false when absolute on the whole disk (phymem/ACPI).
    partition_relative: bool,
    source: &'static str,
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64le(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// Parse and validate one 512-byte runtime-data block.
fn parse_param(b: &[u8]) -> Result<OsParam, String> {
    if b.len() < PARAM_LEN {
        return Err(format!("runtime data too short: {} < {PARAM_LEN} bytes", b.len()));
    }
    let b = &b[..PARAM_LEN];
    if b[0..16] != VENTOY_GUID {
        return Err("bad Ventoy GUID".into());
    }
    let sum: u8 = b.iter().fold(0u8, |a, x| a.wrapping_add(*x));
    if sum != 0 {
        return Err(format!("bad checksum (sum=0x{sum:02x}, want 0x00)"));
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&b[17..33]);
    let path_bytes = &b[45..45 + 384];
    let end = path_bytes.iter().position(|&c| c == 0).unwrap_or(path_bytes.len());
    let img_path = String::from_utf8_lossy(&path_bytes[..end]).into_owned();
    let mut disk_signature = [0u8; 4];
    disk_signature.copy_from_slice(&b[481..485]);
    Ok(OsParam {
        disk_guid,
        disk_size: u64le(b, 33),
        part_id: u16le(b, 41),
        part_type: u16le(b, 43),
        img_path,
        img_size: u64le(b, 429),
        loc_addr: u64le(b, 437),
        loc_len: u32le(b, 445),
        disk_signature,
    })
}

fn param_warnings(p: &OsParam) -> Vec<String> {
    let mut w = Vec::new();
    if p.part_id == 0 {
        w.push("partition id is 0 (Ventoy numbers from 1)".into());
    }
    if p.disk_size == 0 {
        w.push("disk size is 0".into());
    }
    if p.img_size == 0 {
        w.push("image size is 0".into());
    }
    if p.img_path.is_empty() {
        w.push("image path is empty".into());
    }
    if (p.loc_addr == 0) != (p.loc_len == 0) {
        w.push("image-location address/length are inconsistent".into());
    }
    if p.loc_len as u64 > MAX_LOCATION_LEN {
        w.push(format!("image-location length {} exceeds sanity cap", p.loc_len));
    }
    w
}

/// Parse and validate an image-location block. `buf` may be longer than the
/// declared structure; region_count must fit inside it (upstream trusted
/// region_count and could read out of bounds).
fn parse_location(buf: &[u8], partition_relative: bool, source: &'static str) -> Result<Location, String> {
    if buf.len() < LOC_HDR_LEN {
        return Err(format!("image location too short: {} bytes", buf.len()));
    }
    if buf[0..16] != VENTOY_GUID {
        return Err("image location: bad Ventoy GUID".into());
    }
    let image_sector_size = u32le(buf, 16);
    let disk_sector_size = u32le(buf, 20);
    let region_count = u32le(buf, 24);
    for (name, v) in [("image", image_sector_size), ("disk", disk_sector_size)] {
        if v == 0 || !v.is_power_of_two() || !(128..=65536).contains(&v) {
            return Err(format!("image location: implausible {name} sector size {v}"));
        }
    }
    if image_sector_size < disk_sector_size || image_sector_size % disk_sector_size != 0 {
        return Err("image location: image sector size is not a multiple of disk sector size".into());
    }
    if region_count == 0 {
        return Err("image location: zero regions".into());
    }
    if region_count > MAX_REGIONS {
        return Err(format!("image location: region count {region_count} exceeds cap"));
    }
    let need = LOC_HDR_LEN + REGION_LEN * region_count as usize;
    if buf.len() < need {
        return Err(format!(
            "image location truncated: {region_count} regions need {need} bytes, have {}",
            buf.len()
        ));
    }
    let mut regions = Vec::with_capacity(region_count as usize);
    for i in 0..region_count as usize {
        let o = LOC_HDR_LEN + REGION_LEN * i;
        regions.push(Region {
            image_sector_count: u32le(buf, o),
            image_start_sector: u32le(buf, o + 4),
            disk_start_sector: u64le(buf, o + 8),
        });
    }
    Ok(Location { image_sector_size, disk_sector_size, regions, partition_relative, source })
}

fn location_warnings(loc: &Location, img_size: u64) -> Vec<String> {
    let mut w = Vec::new();
    let mut expect_start: u64 = 0;
    let mut total_bytes: u128 = 0;
    for (i, r) in loc.regions.iter().enumerate() {
        if r.image_sector_count == 0 {
            w.push(format!("region {i} has zero length"));
        }
        if r.image_start_sector as u64 != expect_start {
            w.push(format!(
                "region {i} starts at image sector {} but previous regions end at {expect_start} (gap/overlap)",
                r.image_start_sector
            ));
        }
        expect_start = r.image_start_sector as u64 + r.image_sector_count as u64;
        total_bytes += r.image_sector_count as u128 * loc.image_sector_size as u128;
    }
    if img_size > 0 && total_bytes < img_size as u128 {
        w.push(format!("regions cover {total_bytes} bytes, less than image size {img_size}"));
    }
    if img_size > 0 && total_bytes >= img_size as u128 + loc.image_sector_size as u128 {
        w.push(format!("regions cover {total_bytes} bytes, more than one sector past image size {img_size}"));
    }
    w
}

/// Escape control / bidi / invisible characters so a hostile image path
/// cannot spoof the terminal report.
fn sanitize(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let cp = c as u32;
        let bad = cp < 0x20
            || (0x7f..=0x9f).contains(&cp)
            || (0x202a..=0x202e).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || cp == 0x200b || cp == 0x200e || cp == 0x200f || cp == 0xfeff;
        if bad {
            out.push_str(&format!("\\u{{{cp:04X}}}"));
        } else {
            out.push(c);
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fs_name(part_type: u16) -> String {
    FS_TYPES.get(part_type as usize).map(|s| s.to_string()).unwrap_or_else(|| format!("unknown({part_type})"))
}

/// Partition device name: disks ending in a digit take a 'p' separator
/// (nvme0n1p1, mmcblk0p1, nbd0p1, loop0p1, md0p1...), others don't (sda1).
/// Upstream hard-coded nvme/mmc/nbd substrings.
fn partition_name(disk: &str, part_id: u16) -> String {
    if disk.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        format!("{disk}p{part_id}")
    } else {
        format!("{disk}{part_id}")
    }
}

/// Build dmsetup linear-table lines. All arithmetic is checked; a region
/// starting before the partition is an error, not a huge underflowed offset.
fn dmsetup_lines(loc: &Location, part_dev: &str, part_start_sector: u64) -> Result<Vec<String>, String> {
    let ratio = (loc.image_sector_size / loc.disk_sector_size) as u128;
    let mut lines = Vec::new();
    for (i, r) in loc.regions.iter().enumerate() {
        let start = r.image_start_sector as u128 * ratio;
        let count = r.image_sector_count as u128 * ratio;
        let offset = if loc.partition_relative {
            r.disk_start_sector
        } else {
            r.disk_start_sector.checked_sub(part_start_sector).ok_or_else(|| {
                format!("region {i} disk sector {} is before partition start {part_start_sector}", r.disk_start_sector)
            })?
        };
        lines.push(format!("{start} {count} linear {part_dev} {offset}"));
    }
    Ok(lines)
}

// ---------- sources ----------

struct Found {
    param: OsParam,
    source: String,
    /// Location bytes that arrived together with the param (ACPI table /
    /// --from-file), if any.
    bundled_location: Option<Vec<u8>>,
}

fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.by_ref().take(cap).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Interpret an arbitrary dump: ACPI VTOY table, EFI variable (4-byte
/// attribute prefix), raw 512-byte block, or a memory dump containing the
/// block at a 16-byte boundary.
fn param_from_dump(buf: &[u8]) -> Result<(OsParam, Option<Vec<u8>>, &'static str), String> {
    if buf.len() >= ACPI_HDR_LEN + PARAM_LEN && &buf[0..4] == b"VTOY" {
        let p = parse_param(&buf[ACPI_HDR_LEN..])?;
        let loc = if p.loc_len > 0 {
            let start = ACPI_HDR_LEN + PARAM_LEN;
            let end = start.saturating_add(p.loc_len as usize).min(buf.len());
            if end > start { Some(buf[start..end].to_vec()) } else { None }
        } else {
            None
        };
        return Ok((p, loc, "acpi"));
    }
    if let Ok(p) = parse_param(buf) {
        return Ok((p, None, "raw"));
    }
    if buf.len() > 4 {
        if let Ok(p) = parse_param(&buf[4..]) {
            return Ok((p, None, "efivar"));
        }
    }
    // Memory-dump scan; require the whole block inside the buffer
    // (upstream scanned to the end of its mapping and read past it).
    // Bounded to the first 16 MiB so a crafted dump cannot make the
    // GUID+checksum scan quadratic in practice.
    let scan_len = buf.len().min(16 * 1024 * 1024);
    let mut off = 0usize;
    while off + PARAM_LEN <= scan_len {
        if let Ok(p) = parse_param(&buf[off..]) {
            return Ok((p, None, "memdump"));
        }
        off += 16;
    }
    Err("no valid Ventoy runtime data in dump".into())
}

fn param_from_phymem(dev_root: &Path, verbose: bool) -> Result<OsParam, String> {
    const START: u64 = 0x80000;
    const LEN: u64 = 0x20000;
    let path = dev_root.join("mem");
    let mut f = fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
    f.seek(SeekFrom::Start(START)).map_err(|e| format!("seek /dev/mem: {e}"))?;
    let mut buf = vec![0u8; LEN as usize];
    let mut filled = 0usize;
    while filled < buf.len() {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => return Err(format!("read /dev/mem: {e}")),
        }
    }
    buf.truncate(filled);
    let mut off = 0usize;
    while off + PARAM_LEN <= buf.len() {
        if let Ok(p) = parse_param(&buf[off..]) {
            if verbose {
                eprintln!("verbose: runtime data at physical 0x{:x}", START + off as u64);
            }
            return Ok(p);
        }
        off += 16;
    }
    Err("runtime data not found in legacy memory window".into())
}

fn location_from_phymem(dev_root: &Path, p: &OsParam) -> Result<Location, String> {
    if p.loc_addr == 0 || p.loc_len == 0 {
        return Err("no image-location address in runtime data".into());
    }
    if p.loc_len as u64 > MAX_LOCATION_LEN {
        return Err(format!("image-location length {} exceeds sanity cap", p.loc_len));
    }
    let path = dev_root.join("mem");
    let mut f = fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
    f.seek(SeekFrom::Start(p.loc_addr)).map_err(|e| format!("seek /dev/mem: {e}"))?;
    let mut buf = vec![0u8; p.loc_len as usize];
    f.read_exact(&mut buf).map_err(|e| format!("read image location from /dev/mem: {e}"))?;
    parse_location(&buf, false, "phymem")
}

// ---------- disk identification ----------

fn is_possible_disk(name: &str) -> bool {
    !name.starts_with('.')
        && !name.starts_with("ram")
        && !name.starts_with("loop")
        && !name.starts_with("dm-")
        && !name.starts_with("sr")
        && !name.starts_with("zram")
}

fn disk_size_bytes(sys_root: &Path, name: &str) -> Option<u64> {
    let text = fs::read_to_string(sys_root.join("block").join(name).join("size")).ok()?;
    text.trim().parse::<u64>().ok()?.checked_mul(512)
}

/// (guid, signature) stored in the disk's first sector at 0x180 / 0x1b8.
fn disk_identity(dev_root: &Path, name: &str) -> Option<([u8; 16], [u8; 4])> {
    let mut f = fs::File::open(dev_root.join(name)).ok()?;
    let mut buf = [0u8; 512];
    f.read_exact(&mut buf).ok()?;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&buf[0x180..0x190]);
    let mut sig = [0u8; 4];
    sig.copy_from_slice(&buf[0x1b8..0x1bc]);
    Some((guid, sig))
}

fn find_disk(sys_root: &Path, dev_root: &Path, p: &OsParam, verbose: bool) -> Result<String, String> {
    let mut names: Vec<String> = Vec::new();
    let rd = fs::read_dir(sys_root.join("block"))
        .map_err(|e| format!("list {}: {e}", sys_root.join("block").display()))?;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if is_possible_disk(&name) {
            names.push(name);
        }
    }
    names.sort(); // deterministic (upstream used raw readdir order)

    let mut by_identity: Vec<String> = Vec::new();
    let mut by_size_unreadable: Vec<String> = Vec::new();
    for name in &names {
        let size = disk_size_bytes(sys_root, name);
        match disk_identity(dev_root, name) {
            Some((guid, sig)) => {
                if guid == p.disk_guid && sig == p.disk_signature {
                    if verbose && size != Some(p.disk_size) {
                        eprintln!("verbose: {name} identity matches but size {size:?} != {}", p.disk_size);
                    }
                    by_identity.push(name.clone());
                }
            }
            None => {
                // Identity unreadable (permissions): size is the only clue.
                if size == Some(p.disk_size) && p.disk_size > 0 {
                    by_size_unreadable.push(name.clone());
                }
            }
        }
        if verbose {
            eprintln!("verbose: candidate {name} size={size:?}");
        }
    }
    // Upstream bug fixed: a unique size match whose identity mismatched
    // aborted the search instead of falling back to the identity scan.
    let found = if !by_identity.is_empty() { by_identity } else { by_size_unreadable };
    match found.len() {
        1 => Ok(found.into_iter().next().unwrap()),
        0 => Err("no Ventoy disk found".into()),
        _ => Err(format!("more than one disk matches, indistinguishable: {}", found.join(", "))),
    }
}

fn partition_start_sector(sys_root: &Path, part_name: &str) -> Option<u64> {
    let text = fs::read_to_string(sys_root.join("class/block").join(part_name).join("start")).ok()?;
    text.trim().parse::<u64>().ok()
}

// ---------- exFAT fallback (read-only, original implementation) ----------
//
// When neither physical memory nor the ACPI table carries the location,
// walk the exFAT partition ourselves and map the image file's cluster
// chain to disk regions. Offsets produced here are partition-relative.

struct Exfat {
    file: fs::File,
    cluster_size: u64,
    fat_offset: u64,        // bytes
    heap_offset: u64,       // bytes
    cluster_count: u32,
    root_cluster: u32,
}

impl Exfat {
    fn open(path: &Path) -> Result<Exfat, String> {
        let mut file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let mut boot = [0u8; 512];
        file.read_exact(&mut boot).map_err(|e| format!("read exFAT boot sector: {e}"))?;
        if &boot[3..11] != b"EXFAT   " {
            return Err("not an exFAT partition".into());
        }
        let bps_shift = boot[108];
        let spc_shift = boot[109];
        if !(9..=12).contains(&bps_shift) || spc_shift > 25 {
            return Err("implausible exFAT geometry".into());
        }
        let sector_size = 1u64 << bps_shift;
        let cluster_size = sector_size << spc_shift;
        // exFAT spec caps clusters at 32 MiB; without this a crafted boot
        // sector could force a gigantic allocation when reading a directory.
        if cluster_size > 32 * 1024 * 1024 {
            return Err("implausible exFAT cluster size".into());
        }
        let volume_bytes = u64le(&boot, 72).saturating_mul(sector_size);
        let heap_bytes = u32le(&boot, 92) as u64 * cluster_size;
        if volume_bytes > 0 && heap_bytes > volume_bytes {
            return Err("exFAT cluster heap larger than volume".into());
        }
        Ok(Exfat {
            file,
            cluster_size,
            fat_offset: u32le(&boot, 80) as u64 * sector_size,
            heap_offset: u32le(&boot, 88) as u64 * sector_size,
            cluster_count: u32le(&boot, 92),
            root_cluster: u32le(&boot, 96),
        })
    }

    fn read_at(&mut self, off: u64, len: usize) -> Result<Vec<u8>, String> {
        self.file.seek(SeekFrom::Start(off)).map_err(|e| format!("exFAT seek: {e}"))?;
        let mut buf = vec![0u8; len];
        self.file.read_exact(&mut buf).map_err(|e| format!("exFAT read at {off}: {e}"))?;
        Ok(buf)
    }

    fn cluster_offset(&self, cluster: u32) -> Result<u64, String> {
        if cluster < 2 || cluster >= self.cluster_count + 2 {
            return Err(format!("invalid exFAT cluster {cluster}"));
        }
        Ok(self.heap_offset + (cluster as u64 - 2) * self.cluster_size)
    }

    fn fat_next(&mut self, cluster: u32) -> Result<u32, String> {
        let b = self.read_at(self.fat_offset + cluster as u64 * 4, 4)?;
        Ok(u32le(&b, 0))
    }

    /// Cluster list for a chain; `no_fat_chain` means contiguous clusters.
    fn chain(&mut self, first: u32, data_len: u64, no_fat_chain: bool) -> Result<Vec<u32>, String> {
        let need = data_len.div_ceil(self.cluster_size).max(1);
        if need > self.cluster_count as u64 + 2 {
            return Err("exFAT file larger than volume".into());
        }
        let mut out = Vec::new();
        let mut cur = first;
        loop {
            if cur >= 0xFFFF_FFF8 {
                break;
            }
            self.cluster_offset(cur)?; // validates range
            out.push(cur);
            if out.len() as u64 > self.cluster_count as u64 + 2 {
                return Err("exFAT cluster chain loops".into());
            }
            if no_fat_chain {
                if out.len() as u64 >= need {
                    break;
                }
                cur += 1;
            } else {
                cur = self.fat_next(cur)?;
                if out.len() as u64 >= need && data_len > 0 {
                    // Trust data length over a longer chain.
                    break;
                }
            }
        }
        if (out.len() as u64) < need && data_len > 0 {
            return Err("exFAT chain shorter than file size".into());
        }
        Ok(out)
    }

    /// Directory entries (raw 32-byte records) of a directory cluster chain.
    fn dir_entries(&mut self, first_cluster: u32, no_fat_chain: bool, data_len: u64) -> Result<Vec<[u8; 32]>, String> {
        // Root directory has no stream entry; walk its FAT chain fully.
        let clusters = if data_len == 0 && !no_fat_chain {
            let mut v = Vec::new();
            let mut cur = first_cluster;
            loop {
                if cur >= 0xFFFF_FFF8 {
                    break;
                }
                self.cluster_offset(cur)?;
                v.push(cur);
                if v.len() as u64 > self.cluster_count as u64 + 2 {
                    return Err("exFAT root chain loops".into());
                }
                cur = self.fat_next(cur)?;
            }
            v
        } else {
            self.chain(first_cluster, data_len, no_fat_chain)?
        };
        let mut entries = Vec::new();
        for c in clusters {
            let off = self.cluster_offset(c)?;
            let data = self.read_at(off, self.cluster_size as usize)?;
            for chunk in data.chunks_exact(32) {
                if chunk[0] == 0x00 {
                    return Ok(entries); // end-of-directory marker
                }
                let mut e = [0u8; 32];
                e.copy_from_slice(chunk);
                entries.push(e);
            }
        }
        Ok(entries)
    }
}

struct DirItem {
    name: String,
    is_dir: bool,
    first_cluster: u32,
    data_len: u64,
    no_fat_chain: bool,
}

fn parse_dir(entries: &[[u8; 32]]) -> Vec<DirItem> {
    let mut items = Vec::new();
    let mut i = 0usize;
    while i < entries.len() {
        let e = &entries[i];
        if e[0] != 0x85 {
            i += 1;
            continue;
        }
        let secondary = e[1] as usize;
        let is_dir = u16le(e, 4) & 0x10 != 0;
        // Need entries i..=i+secondary to exist.
        if secondary == 0 || i + secondary >= entries.len() {
            break;
        }
        let stream = &entries[i + 1];
        if stream[0] != 0xC0 {
            i += 1 + secondary;
            continue;
        }
        let no_fat_chain = stream[1] & 0x02 != 0;
        let name_len = stream[3] as usize;
        let first_cluster = u32le(stream, 20);
        let data_len = u64le(stream, 24);
        let mut units: Vec<u16> = Vec::new();
        for k in 0..secondary.saturating_sub(1) {
            let ne = &entries[i + 2 + k];
            if ne[0] != 0xC1 {
                continue;
            }
            for j in 0..15 {
                units.push(u16le(ne, 2 + j * 2));
            }
        }
        units.truncate(name_len);
        let name = String::from_utf16_lossy(&units);
        items.push(DirItem { name, is_dir, first_cluster, data_len, no_fat_chain });
        i += 1 + secondary;
    }
    items
}

fn exfat_location(part_path: &Path, img_path: &str) -> Result<Location, String> {
    let mut fsx = Exfat::open(part_path)?;
    let components: Vec<&str> = img_path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    if components.is_empty() {
        return Err("empty image path".into());
    }
    let mut entries = fsx.dir_entries(fsx.root_cluster, false, 0)?;
    let mut found: Option<DirItem> = None;
    for (idx, comp) in components.iter().enumerate() {
        let items = parse_dir(&entries);
        let item = items
            .into_iter()
            .find(|it| it.name.eq_ignore_ascii_case(comp))
            .ok_or_else(|| format!("image not found in exFAT partition: {comp}"))?;
        if idx + 1 == components.len() {
            found = Some(item);
        } else {
            if !item.is_dir {
                return Err(format!("{comp} is not a directory in exFAT partition"));
            }
            entries = fsx.dir_entries(item.first_cluster, item.no_fat_chain, item.data_len)?;
        }
    }
    let item = found.unwrap();
    if item.data_len == 0 {
        return Err("image file is empty in exFAT partition".into());
    }
    let clusters = fsx.chain(item.first_cluster, item.data_len, item.no_fat_chain)?;
    // Byte extents, merged when contiguous.
    let mut extents: Vec<(u64, u64)> = Vec::new(); // (offset, len)
    let mut remaining = item.data_len;
    for c in clusters {
        if remaining == 0 {
            break;
        }
        let off = fsx.cluster_offset(c)?;
        let len = remaining.min(fsx.cluster_size);
        remaining -= len;
        if let Some(last) = extents.last_mut() {
            if last.0 + last.1 == off {
                last.1 += len;
                continue;
            }
        }
        extents.push((off, len));
    }
    // Convert to Ventoy units (2048-byte image sectors, 512-byte disk
    // sectors). Upstream truncated the tail; we round the final region up
    // so the dm table covers the whole image.
    let mut regions = Vec::new();
    let mut image_sector: u64 = 0;
    for (idx, (off, len)) in extents.iter().enumerate() {
        if off % 512 != 0 {
            return Err("exFAT extent not 512-byte aligned".into());
        }
        let last = idx + 1 == extents.len();
        if !last && len % 2048 != 0 {
            return Err("exFAT fragment not 2048-byte aligned; cannot express in Ventoy table".into());
        }
        let count = len.div_ceil(2048);
        regions.push(Region {
            image_sector_count: u32::try_from(count).map_err(|_| "region too large")?,
            image_start_sector: u32::try_from(image_sector).map_err(|_| "image too large")?,
            disk_start_sector: off / 512,
        });
        image_sector += count;
    }
    Ok(Location {
        image_sector_size: 2048,
        disk_sector_size: 512,
        regions,
        partition_relative: true,
        source: "exfat",
    })
}

// ---------- CLI ----------

#[derive(Default)]
struct Opts {
    format: u8, // 0 runtime only, 1 both, 2 location only
    check: bool,
    verbose: bool,
    json: bool,
    no_phymem: bool,
    from_file: Option<PathBuf>,
    location_file: Option<PathBuf>,
    disk: Option<String>,
    sys_root: PathBuf,
    dev_root: PathBuf,
}

fn usage() -> &'static str {
    "Usage: vtoydump-rust [ -lL ] [ -v ] [options]\n  none   Only print ventoy runtime data\n  -l     Print ventoy runtime data and image location table\n  -L     Only print image location table (used to generate dmsetup table)\n  -c     Check whether ventoy runtime data exist (exit 0/1)\n  -v     Verbose, print additional debug info to stderr\n  -h, --help     Print this help info\n      --version  Print version\n      --json     Machine-readable JSON output (new)\n      --from-file FILE      Read runtime data from a dump instead of the\n                            live system: ACPI VTOY table, EFI variable,\n                            raw 512-byte block, or memory dump (new)\n      --location-file FILE  Read image-location block from FILE (new)\n      --disk NAME           Use this disk (e.g. sda or /dev/sda), skip\n                            auto-detection (new)\n      --sys-root DIR        sysfs root (default /sys; containers/tests)\n      --dev-root DIR        dev root (default /dev; containers/tests)\n      --no-phymem           Never touch /dev/mem (new)\nExit codes: 0 ok, 1 runtime data not found, 2 usage error,\n            3 disk not found/ambiguous, 4 image location unavailable\n"
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts { sys_root: PathBuf::from("/sys"), dev_root: PathBuf::from("/dev"), ..Default::default() };
    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0usize;
    let take = |i: &mut usize, flag: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{flag} needs a value"))
    };
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", usage());
                exit(0);
            }
            "--version" => {
                println!("vtoydump-rust {VERSION} (clean-room Rust rewrite of ventoy/vtoydump, GPL-3.0-or-later)");
                exit(0);
            }
            "--json" => o.json = true,
            "--no-phymem" => o.no_phymem = true,
            "--from-file" => o.from_file = Some(PathBuf::from(take(&mut i, a)?)),
            "--location-file" => o.location_file = Some(PathBuf::from(take(&mut i, a)?)),
            "--disk" => o.disk = Some(take(&mut i, a)?),
            "--sys-root" => o.sys_root = PathBuf::from(take(&mut i, a)?),
            "--dev-root" => o.dev_root = PathBuf::from(take(&mut i, a)?),
            s if s.starts_with("--from-file=") => o.from_file = Some(PathBuf::from(&s[12..])),
            s if s.starts_with("--location-file=") => o.location_file = Some(PathBuf::from(&s[16..])),
            s if s.starts_with("--disk=") => o.disk = Some(s[7..].to_string()),
            s if s.starts_with("--sys-root=") => o.sys_root = PathBuf::from(&s[11..]),
            s if s.starts_with("--dev-root=") => o.dev_root = PathBuf::from(&s[11..]),
            s if s.starts_with('-') && s.len() > 1 && !s.starts_with("--") => {
                for c in s[1..].chars() {
                    match c {
                        'l' => o.format = 1,
                        'L' => o.format = 2,
                        'c' => o.check = true,
                        'v' => o.verbose = true,
                        'h' => {
                            print!("{}", usage());
                            exit(0);
                        }
                        _ => return Err(format!("unknown option -{c}")),
                    }
                }
            }
            s => return Err(format!("unknown argument {s:?}")),
        }
        i += 1;
    }
    Ok(o)
}

fn acquire_param(o: &Opts) -> Result<Found, String> {
    if let Some(path) = &o.from_file {
        let buf = read_capped(path, 64 * 1024 * 1024).map_err(|e| format!("read {}: {e}", path.display()))?;
        let (param, bundled, kind) = param_from_dump(&buf)?;
        return Ok(Found { param, source: format!("file:{kind}"), bundled_location: bundled });
    }
    // 1. ACPI VTOY table
    let acpi = o.sys_root.join("firmware/acpi/tables/VTOY");
    if let Ok(buf) = read_capped(&acpi, MAX_LOCATION_LEN + 4096) {
        match param_from_dump(&buf) {
            Ok((param, bundled, _)) => {
                return Ok(Found { param, source: "acpi".into(), bundled_location: bundled });
            }
            Err(e) => {
                if o.verbose {
                    eprintln!("verbose: ACPI VTOY table unusable: {e}");
                }
            }
        }
    }
    // 2. EFI variable (new efivars, then legacy vars)
    let efi = o.sys_root.join("firmware/efi");
    if efi.exists() {
        for rel in [format!("efivars/{EFIVAR_NAME}"), format!("vars/{EFIVAR_NAME}/data")] {
            let path = efi.join(&rel);
            if let Ok(buf) = read_capped(&path, 4096) {
                if let Ok((param, _, _)) = param_from_dump(&buf) {
                    return Ok(Found { param, source: "efivar".into(), bundled_location: None });
                } else if o.verbose {
                    eprintln!("verbose: {rel} present but invalid");
                }
            }
        }
        // UEFI system: upstream never tried phymem here, but a failed
        // efivar read on a Ventoy boot is worth one guarded attempt.
        if o.no_phymem {
            return Err("ventoy runtime data not found (efivar)".into());
        }
    }
    // 3. Legacy BIOS physical memory
    if o.no_phymem {
        return Err("ventoy runtime data not found".into());
    }
    let param = param_from_phymem(&o.dev_root, o.verbose)?;
    Ok(Found { param, source: "phymem".into(), bundled_location: None })
}

fn acquire_location(o: &Opts, found: &Found, disk: &str) -> Result<Location, String> {
    let p = &found.param;
    let mut errors: Vec<String> = Vec::new();
    if let Some(path) = &o.location_file {
        let buf = read_capped(path, MAX_LOCATION_LEN).map_err(|e| format!("read {}: {e}", path.display()))?;
        return parse_location(&buf, false, "file");
    }
    if let Some(buf) = &found.bundled_location {
        match parse_location(buf, false, "acpi") {
            Ok(l) => return Ok(l),
            Err(e) => errors.push(e),
        }
    }
    if !o.no_phymem && o.from_file.is_none() {
        match location_from_phymem(&o.dev_root, p) {
            Ok(l) => return Ok(l),
            Err(e) => errors.push(e),
        }
    }
    // ACPI table may carry the location even when the param came from efivar.
    if o.from_file.is_none() {
        let acpi = o.sys_root.join("firmware/acpi/tables/VTOY");
        if let Ok(buf) = read_capped(&acpi, MAX_LOCATION_LEN + 4096) {
            if let Ok((ap, bundled, _)) = param_from_dump(&buf) {
                if ap.loc_len > 0 {
                    if let Some(b) = bundled {
                        match parse_location(&b, false, "acpi") {
                            Ok(l) => return Ok(l),
                            Err(e) => errors.push(e),
                        }
                    }
                }
            }
        }
    }
    // exFAT fallback: parse the partition ourselves.
    if p.part_type == 0 {
        let part = partition_name(disk, p.part_id);
        let part_path = o.dev_root.join(&part);
        match exfat_location(&part_path, &p.img_path) {
            Ok(l) => return Ok(l),
            Err(e) => errors.push(format!("exfat: {e}")),
        }
    }
    Err(format!("failed to find image location ({})", errors.join("; ")))
}

fn print_runtime(p: &OsParam, disk: &str) {
    println!("=== ventoy runtime data ===");
    println!("disk name : /dev/{disk}");
    println!("disk size : {}", p.disk_size);
    println!("disk part : {}", p.part_id);
    println!("filesystem: {}", fs_name(p.part_type));
    println!("image size: {}", p.img_size);
    println!("image path: {}", sanitize(&p.img_path));
}

fn print_json(found: &Found, disk: &str, loc: Option<&Location>, dm: Option<&[String]>, warnings: &[String]) {
    let p = &found.param;
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("  \"tool\": \"vtoydump-rust\", \"version\": \"{VERSION}\",\n"));
    s.push_str(&format!("  \"source\": \"{}\",\n", json_escape(&found.source)));
    s.push_str(&format!("  \"disk\": \"/dev/{}\",\n", json_escape(disk)));
    s.push_str(&format!("  \"disk_size\": {},\n", p.disk_size));
    s.push_str(&format!("  \"disk_guid\": \"{}\",\n", hex(&p.disk_guid)));
    s.push_str(&format!("  \"disk_signature\": \"{}\",\n", hex(&p.disk_signature)));
    s.push_str(&format!("  \"partition\": {},\n", p.part_id));
    s.push_str(&format!("  \"filesystem\": \"{}\",\n", fs_name(p.part_type)));
    s.push_str(&format!("  \"image_size\": {},\n", p.img_size));
    s.push_str(&format!("  \"image_path\": \"{}\",\n", json_escape(&p.img_path)));
    if let Some(l) = loc {
        s.push_str(&format!(
            "  \"location\": {{\"source\": \"{}\", \"image_sector_size\": {}, \"disk_sector_size\": {}, \"partition_relative\": {}, \"regions\": [",
            l.source, l.image_sector_size, l.disk_sector_size, l.partition_relative
        ));
        let parts: Vec<String> = l
            .regions
            .iter()
            .map(|r| {
                format!(
                    "{{\"image_start_sector\": {}, \"image_sector_count\": {}, \"disk_start_sector\": {}}}",
                    r.image_start_sector, r.image_sector_count, r.disk_start_sector
                )
            })
            .collect();
        s.push_str(&parts.join(", "));
        s.push_str("]},\n");
    }
    if let Some(lines) = dm {
        let parts: Vec<String> = lines.iter().map(|l| format!("\"{}\"", json_escape(l))).collect();
        s.push_str(&format!("  \"dmsetup\": [{}],\n", parts.join(", ")));
    }
    let wp: Vec<String> = warnings.iter().map(|w| format!("\"{}\"", json_escape(w))).collect();
    s.push_str(&format!("  \"warnings\": [{}]\n}}\n", wp.join(", ")));
    print!("{s}");
}

fn run() -> i32 {
    let o = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}\n{}", usage());
            return 2;
        }
    };
    let found = match acquire_param(&o) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if o.check {
        if o.verbose {
            eprintln!("verbose: runtime data present via {}", found.source);
        }
        return 0;
    }
    let p = &found.param;
    let mut warnings = param_warnings(p);
    let disk = match &o.disk {
        Some(d) => d.trim_start_matches("/dev/").to_string(),
        None => match find_disk(&o.sys_root, &o.dev_root, p, o.verbose) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("{e}");
                return 3;
            }
        },
    };
    let mut loc: Option<Location> = None;
    let mut dm: Option<Vec<String>> = None;
    if o.format >= 1 {
        match acquire_location(&o, &found, &disk) {
            Ok(l) => {
                warnings.extend(location_warnings(&l, p.img_size));
                let part = partition_name(&disk, p.part_id);
                let part_dev = format!("/dev/{part}");
                let part_start = if l.partition_relative {
                    0
                } else {
                    match partition_start_sector(&o.sys_root, &part) {
                        Some(v) => v,
                        None => {
                            warnings.push(format!(
                                "partition start for {part} not in sysfs; assuming 2048 sectors"
                            ));
                            2048
                        }
                    }
                };
                match dmsetup_lines(&l, &part_dev, part_start) {
                    Ok(lines) => dm = Some(lines),
                    Err(e) => {
                        eprintln!("{e}");
                        return 4;
                    }
                }
                loc = Some(l);
            }
            Err(e) => {
                eprintln!("{e}");
                return 4;
            }
        }
    }
    if o.verbose {
        eprintln!("verbose: source={} disk=/dev/{disk}", found.source);
        for w in &warnings {
            eprintln!("warning: {w}");
        }
    }
    if o.json {
        print_json(&found, &disk, loc.as_ref(), dm.as_deref(), &warnings);
        return 0;
    }
    if o.format <= 1 {
        print_runtime(p, &disk);
    }
    if o.format >= 1 {
        if o.format == 1 {
            println!("=== ventoy image location ===");
        }
        if let Some(lines) = &dm {
            for l in lines {
                println!("{l}");
            }
        }
    }
    0
}

fn main() {
    exit(run());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_param() -> Vec<u8> {
        let mut b = vec![0u8; PARAM_LEN];
        b[0..16].copy_from_slice(&VENTOY_GUID);
        b[17..33].copy_from_slice(&[0x11; 16]);
        b[33..41].copy_from_slice(&32_000_000_000u64.to_le_bytes());
        b[41..43].copy_from_slice(&1u16.to_le_bytes());
        b[43..45].copy_from_slice(&0u16.to_le_bytes());
        let path = b"/ubuntu-24.04.iso";
        b[45..45 + path.len()].copy_from_slice(path);
        b[429..437].copy_from_slice(&4_194_304u64.to_le_bytes());
        b[437..445].copy_from_slice(&0x100000u64.to_le_bytes());
        b[445..449].copy_from_slice(&60u32.to_le_bytes());
        b[481..485].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        fix_checksum(&mut b);
        b
    }
    fn fix_checksum(b: &mut [u8]) {
        b[16] = 0;
        let sum: u8 = b.iter().fold(0u8, |a, x| a.wrapping_add(*x));
        b[16] = 0u8.wrapping_sub(sum);
    }
    fn make_location() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&VENTOY_GUID);
        b.extend_from_slice(&2048u32.to_le_bytes());
        b.extend_from_slice(&512u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        // region 0: image 0..1024 (2048B sectors), disk sector 100000
        b.extend_from_slice(&1024u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&100000u64.to_le_bytes());
        // region 1: image 1024..2048, disk sector 200000
        b.extend_from_slice(&1024u32.to_le_bytes());
        b.extend_from_slice(&1024u32.to_le_bytes());
        b.extend_from_slice(&200000u64.to_le_bytes());
        b
    }

    #[test]
    fn param_roundtrip() {
        let p = parse_param(&make_param()).unwrap();
        assert_eq!(p.disk_size, 32_000_000_000);
        assert_eq!(p.part_id, 1);
        assert_eq!(p.img_path, "/ubuntu-24.04.iso");
        assert_eq!(p.img_size, 4_194_304);
        assert_eq!(p.disk_signature, [0xAA, 0xBB, 0xCC, 0xDD]);
    }

    #[test]
    fn param_rejects_bad_guid_checksum_short() {
        let mut b = make_param();
        b[0] ^= 1;
        assert!(parse_param(&b).is_err());
        let mut b = make_param();
        b[100] ^= 1; // breaks checksum
        assert!(parse_param(&b).is_err());
        assert!(parse_param(&make_param()[..100]).is_err());
    }

    #[test]
    fn dump_formats() {
        let raw = make_param();
        let (p, _, kind) = param_from_dump(&raw).unwrap();
        assert_eq!(kind, "raw");
        assert_eq!(p.part_id, 1);
        // efivar with 4-byte attributes
        let mut efi = vec![7u8, 0, 0, 0];
        efi.extend_from_slice(&raw);
        assert_eq!(param_from_dump(&efi).unwrap().2, "efivar");
        // ACPI table with bundled location
        let mut acpi = Vec::new();
        acpi.extend_from_slice(b"VTOY");
        acpi.extend_from_slice(&[0u8; 32]);
        acpi.extend_from_slice(&raw);
        acpi.extend_from_slice(&make_location());
        let (_, bundled, kind) = param_from_dump(&acpi).unwrap();
        assert_eq!(kind, "acpi");
        assert_eq!(bundled.unwrap().len(), 60);
        // memdump at offset 0x100
        let mut mem = vec![0u8; 0x100];
        mem.extend_from_slice(&raw);
        assert_eq!(param_from_dump(&mem).unwrap().2, "memdump");
        assert!(param_from_dump(&[0u8; 64]).is_err());
    }

    #[test]
    fn location_validation() {
        let loc = parse_location(&make_location(), false, "test").unwrap();
        assert_eq!(loc.regions.len(), 2);
        // truncated region table (upstream would read out of bounds)
        let mut b = make_location();
        b.truncate(30);
        assert!(parse_location(&b, false, "test").is_err());
        // zero disk sector size (upstream divided by it)
        let mut b = make_location();
        b[20..24].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_location(&b, false, "test").is_err());
        // absurd region count
        let mut b = make_location();
        b[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_location(&b, false, "test").is_err());
    }

    #[test]
    fn dmsetup_math_and_underflow() {
        let loc = parse_location(&make_location(), false, "test").unwrap();
        let lines = dmsetup_lines(&loc, "/dev/sda1", 2048).unwrap();
        assert_eq!(lines[0], "0 4096 linear /dev/sda1 97952");
        assert_eq!(lines[1], "4096 4096 linear /dev/sda1 197952");
        // region before partition start: error, not underflow
        assert!(dmsetup_lines(&loc, "/dev/sda1", 300000).is_err());
        // partition-relative (exFAT): no subtraction
        let loc = parse_location(&make_location(), true, "test").unwrap();
        let lines = dmsetup_lines(&loc, "/dev/sda1", 2048).unwrap();
        assert_eq!(lines[0], "0 4096 linear /dev/sda1 100000");
    }

    #[test]
    fn partition_naming() {
        assert_eq!(partition_name("sda", 1), "sda1");
        assert_eq!(partition_name("nvme0n1", 2), "nvme0n1p2");
        assert_eq!(partition_name("mmcblk0", 1), "mmcblk0p1");
        assert_eq!(partition_name("nbd0", 1), "nbd0p1");
        assert_eq!(partition_name("loop0", 1), "loop0p1");
        assert_eq!(partition_name("vda", 3), "vda3");
    }

    #[test]
    fn sanitize_and_json() {
        assert_eq!(sanitize("a\u{202e}b\nc"), "a\\u{202E}b\\u{000A}c");
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(fs_name(0), "exfat");
        assert_eq!(fs_name(99), "unknown(99)");
    }

    #[test]
    fn exfat_dir_truncated_secondary_no_panic() {
        // File entry claiming 3 secondaries but only 2 entries follow.
        let mut e = [[0u8; 32]; 3];
        e[0][0] = 0x85;
        e[0][1] = 3;
        e[1][0] = 0xC0;
        e[2][0] = 0xC1;
        assert!(parse_dir(&e).is_empty());
    }

    #[test]
    fn exfat_synthetic() {
        // Build a minimal exFAT partition: 512B sectors, 8-sector clusters
        // (4 KiB), FAT at sector 24, heap at sector 64, root cluster 2,
        // image file at clusters 5..6 (contiguous, NoFatChain) named
        // "test.iso", size 6000 bytes -> one region, ceil(6000/2048)=3.
        let sector = 512usize;
        let cluster = 4096usize;
        let total_sectors = 512usize;
        let mut img = vec![0u8; total_sectors * sector];
        img[3..11].copy_from_slice(b"EXFAT   ");
        img[80..84].copy_from_slice(&24u32.to_le_bytes()); // fat offset
        img[84..88].copy_from_slice(&8u32.to_le_bytes()); // fat length
        img[88..92].copy_from_slice(&64u32.to_le_bytes()); // heap offset
        img[92..96].copy_from_slice(&50u32.to_le_bytes()); // cluster count
        img[96..100].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        img[108] = 9; // 512
        img[109] = 3; // 8 sectors/cluster
        img[110] = 1;
        // FAT: root cluster 2 -> end
        let fat = 24 * sector;
        img[fat + 8..fat + 12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        // root dir at cluster 2: heap + 0
        let root = 64 * sector;
        // file entry
        img[root] = 0x85;
        img[root + 1] = 2; // secondary count
        // stream entry
        let s = root + 32;
        img[s] = 0xC0;
        img[s + 1] = 0x03; // allocation possible + no fat chain
        img[s + 3] = 8; // name length "test.iso"
        img[s + 20..s + 24].copy_from_slice(&5u32.to_le_bytes());
        img[s + 24..s + 32].copy_from_slice(&6000u64.to_le_bytes());
        // name entry
        let n = root + 64;
        img[n] = 0xC1;
        for (i, u) in "test.iso".encode_utf16().enumerate() {
            img[n + 2 + i * 2..n + 4 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        let dir = env::temp_dir().join(format!("vtoydump-rust-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("part.img");
        fs::write(&path, &img).unwrap();
        let loc = exfat_location(&path, "/test.iso").unwrap();
        assert!(loc.partition_relative);
        assert_eq!(loc.regions.len(), 1);
        // cluster 5 offset = heap(64*512) + 3*4096 = 45056 -> sector 88
        assert_eq!(loc.regions[0].disk_start_sector, 88);
        assert_eq!(loc.regions[0].image_sector_count, 3);
        let lines = dmsetup_lines(&loc, "/dev/sda1", 2048).unwrap();
        assert_eq!(lines[0], "0 12 linear /dev/sda1 88");
        assert!(exfat_location(&path, "/missing.iso").is_err());
        let _ = cluster;
        fs::remove_dir_all(&dir).ok();
    }
}

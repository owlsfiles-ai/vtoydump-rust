#!/usr/bin/env python3
"""Generate a synthetic Ventoy boot fixture for offline testing.

Creates, under the given directory:
  param.bin      raw 512-byte runtime-data block
  acpi.bin       ACPI VTOY table (header + param + location)
  efivar.bin     EFI variable (4-byte attributes + param)
  location.bin   raw image-location block (2 regions)
  sys/block/sdz/size, sys/class/block/sdz1/start   fake sysfs
  dev/sdz        fake disk first sector (guid at 0x180, signature 0x1b8)

No real disk is touched. Values match the unit tests.
"""
import os
import struct
import sys

GUID = bytes([0x20, 0x20, 0x77, 0x77, 0x77, 0x2E, 0x76, 0x65,
              0x6E, 0x74, 0x6F, 0x79, 0x2E, 0x6E, 0x65, 0x74])
DISK_GUID = bytes([0x11] * 16)
DISK_SIZE = 32_000_000_000
IMG_PATH = b"/ubuntu-24.04.iso"
IMG_SIZE = 4_194_304  # 2048 image sectors of 2048 bytes


def make_param() -> bytes:
    b = bytearray(512)
    b[0:16] = GUID
    b[17:33] = DISK_GUID
    struct.pack_into("<Q", b, 33, DISK_SIZE)
    struct.pack_into("<H", b, 41, 1)   # partition 1
    struct.pack_into("<H", b, 43, 0)   # exfat
    b[45:45 + len(IMG_PATH)] = IMG_PATH
    struct.pack_into("<Q", b, 429, IMG_SIZE)
    struct.pack_into("<Q", b, 437, 0x100000)
    struct.pack_into("<I", b, 445, 60)  # location length
    b[481:485] = bytes([0xAA, 0xBB, 0xCC, 0xDD])
    b[16] = (-sum(b)) & 0xFF
    assert sum(b) & 0xFF == 0
    return bytes(b)


def make_location() -> bytes:
    out = bytearray()
    out += GUID
    out += struct.pack("<III", 2048, 512, 2)
    out += struct.pack("<IIQ", 1024, 0, 100000)
    out += struct.pack("<IIQ", 1024, 1024, 200000)
    return bytes(out)


def main() -> None:
    root = sys.argv[1] if len(sys.argv) > 1 else "fixture"
    os.makedirs(os.path.join(root, "sys/block/sdz"), exist_ok=True)
    os.makedirs(os.path.join(root, "sys/class/block/sdz1"), exist_ok=True)
    os.makedirs(os.path.join(root, "dev"), exist_ok=True)
    param, loc = make_param(), make_location()
    with open(os.path.join(root, "param.bin"), "wb") as f:
        f.write(param)
    with open(os.path.join(root, "location.bin"), "wb") as f:
        f.write(loc)
    with open(os.path.join(root, "efivar.bin"), "wb") as f:
        f.write(struct.pack("<I", 7) + param)
    acpi = bytearray(36)
    acpi[0:4] = b"VTOY"
    struct.pack_into("<I", acpi, 4, 36 + len(param) + len(loc))
    with open(os.path.join(root, "acpi.bin"), "wb") as f:
        f.write(bytes(acpi) + param + loc)
    with open(os.path.join(root, "sys/block/sdz/size"), "w") as f:
        f.write(str(DISK_SIZE // 512) + "\n")
    with open(os.path.join(root, "sys/class/block/sdz1/start"), "w") as f:
        f.write("2048\n")
    disk = bytearray(512)
    disk[0x180:0x190] = DISK_GUID
    disk[0x1B8:0x1BC] = bytes([0xAA, 0xBB, 0xCC, 0xDD])
    with open(os.path.join(root, "dev/sdz"), "wb") as f:
        f.write(bytes(disk))
    print(f"fixture written to {root}")


if __name__ == "__main__":
    main()

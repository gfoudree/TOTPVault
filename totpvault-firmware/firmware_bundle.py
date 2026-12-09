"""Build the TOTPVault WebUSB bundle from the production partition map."""
import csv
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path

NAMES = ("bootloader.bin", "partition-table.bin", "firmware.bin")


def number(value):
    value = value.strip().upper()
    scale = {"K": 1024, "M": 1024**2}
    if value[-1:] in scale:
        return int(value[:-1], 0) * scale[value[-1]]
    return int(value, 0)


def layout():
    # ESP32-C3 ROM loads the bootloader at zero. IDF config sets the table offset.
    config = Path("sdkconfig.defaults").read_text()
    table = number(re.search(r"^CONFIG_PARTITION_TABLE_OFFSET=(\S+)$", config, re.M)[1])
    capacity = number(re.search(r"^CONFIG_ESPTOOLPY_FLASHSIZE_(\d+M)B=y$", config, re.M)[1])
    parts = []
    for row in csv.reader(Path("partition_table.csv").read_text().splitlines()):
        if not row or row[0].lstrip().startswith("#"):
            continue
        name, kind, subtype, start, size = (v.strip() for v in row[:5])
        parts.append((number(start), number(size), name, kind, subtype))
    parts.sort()
    end = table + 4096
    for start, size, *_ in parts:
        if start < end or start % 4096 or size <= 0 or size % 4096 or start + size > capacity:
            raise ValueError("Invalid partition geometry")
        end = start + size
    app, = [p for p in parts if p[3:] == ("app", "factory")]
    if not any(p[3:] == ("data", "nvs") for p in parts):
        raise ValueError("Missing NVS partition")
    return dict(zip(NAMES, [(0, table), (table, parts[0][0]), (app[0], app[0]+app[1])]))


def build(paths):
    if len(paths) != len(NAMES):
        raise ValueError("Expected three encrypted images")
    ranges = layout()
    files = {name: Path(path).read_bytes() for name, path in zip(NAMES, paths)}
    for name, data in files.items():
        start, limit = ranges[name]
        if not data or len(data) % 16 or start + ((len(data)+4095)//4096)*4096 > limit:
            raise ValueError(f"{name} exceeds its erase range or has invalid ciphertext length")
    files[".layout"] = json.dumps(ranges, separators=(",", ":")).encode()
    files[".manifest"] = json.dumps({k: hashlib.sha512(v).hexdigest() for k,v in files.items()}).encode()
    with tarfile.open("firmware.tar", "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))


if __name__ == "__main__":
    if sys.argv[1] == "offset":
        print(hex(layout()[sys.argv[2]][0]))
    else:
        build(sys.argv[1:])

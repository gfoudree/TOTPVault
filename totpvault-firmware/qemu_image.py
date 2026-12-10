"""Build an ESP32-C3 QEMU flash image and provision its matching eFuses.

Each build uses a fresh RSA signing key, AES-XTS flash key, and NVS HMAC key.
The temporary directory holds all intermediate files and key material. Only
the encrypted flash image and its matching virtual eFuse file are published.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from firmware_bundle import layout


def run(*args):
    subprocess.run(args, check=True)


def wait_for_rom_serial(process, port):
    """Wait for the QEMU serial listener to accept a connection."""
    deadline = time.monotonic() + 5
    while True:
        if process.poll() is not None:
            raise RuntimeError("QEMU exited before eFuse provisioning")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            if time.monotonic() >= deadline:
                raise RuntimeError("QEMU ROM serial port did not open") from None
            time.sleep(0.05)


def provision(qemu, efuse, signing_digest, hmac_key, flash_key):
    """Burn the debug keys and security settings into QEMU's eFuse backing file."""
    efuse.write_bytes(bytes(1024))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    # Strap mode 0x02 selects the ESP32-C3 ROM downloader. Bind the emulator's
    # UART to loopback so espefuse always targets this virtual device.
    qemu_command = [
        qemu,
        "-nographic",
        "-M", "esp32c3",
        "-monitor", "none",
        "-global", "driver=esp32c3.gpio,property=strap_mode,value=0x02",
        "-drive", f"file={efuse},if=none,format=raw,id=efuse",
        "-global", "driver=nvram.esp32c3.efuse,property=drive,value=efuse",
        "-serial", f"tcp:127.0.0.1:{port},server=on,wait=off",
    ]
    with subprocess.Popen(qemu_command, stdin=subprocess.DEVNULL) as process:
        try:
            wait_for_rom_serial(process, port)
            espefuse = (
                "espefuse.py",
                "--chip", "esp32c3",
                "--port", f"socket://127.0.0.1:{port}",
                "--before", "no_reset",
                "--do-not-confirm",
            )

            # The ROM checks the signing digest. The firmware derives its NVS
            # encryption keys from the HMAC slot, and the flash engine uses XTS.
            run(
                *espefuse, "burn_key",
                "BLOCK_KEY2", signing_digest, "SECURE_BOOT_DIGEST0",
                "BLOCK_KEY3", hmac_key, "HMAC_UP",
                "BLOCK_KEY4", flash_key, "XTS_AES_128_KEY",
            )

            # Enable secure boot and flash encryption after installing their
            # keys. Revoke the two unused signing slots and restrict ROM download.
            # A factory calibration version keeps ESP-IDF from waiting for an
            # ADC2 self-calibration completion event that QEMU doesn't deliver.
            run(
                *espefuse, "burn_efuse",
                "WAFER_VERSION_MINOR_LO", "3",
                "BLK_VERSION_MAJOR", "1",
                "SECURE_BOOT_EN", "1",
                "SPI_BOOT_CRYPT_CNT", "1",
                "SECURE_BOOT_KEY_REVOKE1", "1",
                "SECURE_BOOT_KEY_REVOKE2", "1",
                "DIS_DOWNLOAD_MANUAL_ENCRYPT", "1",
                "DIS_DOWNLOAD_ICACHE", "1",
            )

            # Apply write protection last so it cannot block the earlier burns.
            run(*espefuse, "write_protect_efuse", "RD_DIS", "SPI_BOOT_CRYPT_CNT")
        finally:
            process.terminate()
            process.wait()


def package_flash(build_dir, image, signing_key, flash_key):
    """Sign and encrypt the bootloader, partition table, and app at their flash offsets."""
    work = image.parent
    app = work / "firmware.bin"
    esptool = ("esptool.py", "--chip", "esp32c3")
    run(
        *esptool, "elf2image",
        "--version", "2",
        "--output", app,
        build_dir / "totpvault-firmware",
    )

    # Use the same partition map as the hardware build. XTS encryption depends
    # on the flash address, so encrypt each image for the offset used to merge it.
    ranges = layout()
    sources = (
        build_dir / "build/bootloader.bin",
        build_dir / "build/partition-table.bin",
        app,
    )
    segments = []
    for source in sources:
        start, end = ranges[source.name]
        signed = work / f"{source.stem}-signed.bin"
        encrypted = work / f"{source.stem}-encrypted.bin"
        run(
            "espsecure.py", "sign_data",
            "--version", "2",
            "--keyfile", signing_key,
            "--output", signed,
            source,
        )
        run(
            "espsecure.py", "encrypt_flash_data",
            "--aes_xts",
            "--keyfile", flash_key,
            "--address", hex(start),
            "--output", encrypted,
            signed,
        )
        if encrypted.stat().st_size > end - start:
            raise ValueError(f"{source.name} exceeds its flash region")
        segments.extend((hex(start), encrypted))

    run(
        *esptool, "merge_bin",
        "--fill-flash-size", "4MB",
        "-o", image,
        "--flash_mode", "dio",
        "--flash_freq", "80m",
        "--flash_size", "4MB",
        *segments,
    )


def build(qemu, build_dir, flash, efuse):
    with tempfile.TemporaryDirectory(prefix="qemu-image-", dir=flash.parent) as temp:
        work = Path(temp).resolve()
        signing_key = work / "signing.pem"
        signing_digest = work / "digest.bin"
        flash_key = work / "flash-key.bin"
        hmac_key = work / "hmac-key.bin"

        # Generate independent 256-bit keys for flash encryption and NVS HMAC.
        flash_key.write_bytes(os.urandom(32))
        hmac_key.write_bytes(os.urandom(32))
        run("openssl", "genrsa", "-out", signing_key, "3072")
        run(
            "espsecure.py", "digest_sbv2_public_key",
            "--keyfile", signing_key,
            "--output", signing_digest,
        )

        flash_image = work / "flash.bin"
        efuse_image = work / "efuse.bin"
        package_flash(build_dir, flash_image, signing_key, flash_key)
        provision(qemu, efuse_image, signing_digest, hmac_key, flash_key)

        # The eFuse file contains debug keys. Publish the flash image last so
        # an interrupted replacement leaves qemu-test a missing image to rebuild.
        efuse_image.chmod(0o600)
        flash.unlink(missing_ok=True)
        efuse_image.replace(efuse)
        flash_image.replace(flash)


if __name__ == "__main__":
    qemu, build_dir, flash, efuse = sys.argv[1:]
    build(qemu, Path(build_dir), Path(flash), Path(efuse))

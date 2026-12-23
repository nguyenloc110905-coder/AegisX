"""Create a real, isolated Fedora guest for the eight opt-in native tests.

Run as the ordinary WSL test account. Never changes host PID/capability policy.
Private SSH material stays in that account's 0700 home directory, outside Git.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess

LAB = Path(__file__).resolve().parents[1]
DISKS = LAB / "work/native-vm"
PRIVATE = Path.home() / "aegisx-native-lab"
IMAGE = "Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2"
CHECKSUM = "Fedora-Cloud-44-1.7-x86_64-CHECKSUM"
BASE_URL = "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/"


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def fetch(url, destination):
    if destination.exists():
        return
    partial = destination.with_suffix(destination.suffix + ".partial")
    print("Downloading", destination.name, flush=True)
    run("curl", "--fail", "--location", "--retry", "5", "--connect-timeout", "30",
        "--continue-at", "-", "--output", partial, url)
    partial.rename(destination)


def main():
    assert os.getuid() != 0, "QEMU and setup run as an ordinary user"
    os.umask(0o077)
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    DISKS.mkdir(parents=True, exist_ok=True)
    fetch(BASE_URL + CHECKSUM, DISKS / CHECKSUM)
    fetch("https://fedoraproject.org/fedora.gpg", PRIVATE / "fedora.gpg")
    verified = run("gpgv", "--keyring", PRIVATE / "fedora.gpg", "--output", "-", DISKS / CHECKSUM,
                   capture_output=True, text=True)
    match = re.search(r"SHA256 \(" + re.escape(IMAGE) + r"\) = ([0-9a-f]{64})", verified.stdout)
    assert match, "Signed checksum must identify this exact image"
    fetch(BASE_URL + IMAGE, DISKS / IMAGE)
    digest = hashlib.file_digest((DISKS / IMAGE).open("rb"), "sha256").hexdigest()
    assert digest == match[1], "Downloaded image does not match signed checksum"
    (DISKS / "image-verification.json").write_text(json.dumps({
        "image": IMAGE, "sha256": digest, "signature_verified": True,
        "verification": verified.stderr, "source": BASE_URL,
    }, indent=2))
    key = PRIVATE / "admin-key"
    host_key = PRIVATE / "guest-host-key"
    for target in (key, host_key):
        if not target.exists():
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", target)
    password_file = PRIVATE / "tester-password"
    if not password_file.exists():
        password_file.write_text(secrets.token_urlsafe(24))
    password_hash = run("openssl", "passwd", "-6", "-stdin", input=password_file.read_bytes(),
                        capture_output=True).stdout.decode().strip()
    pubkey = key.with_suffix(".pub").read_text().strip()
    host_pubkey = host_key.with_suffix(".pub").read_text().strip()
    config = {
        "disable_root": False, "ssh_pwauth": False,
        "users": [
            {"name": "root", "ssh_authorized_keys": [pubkey]},
            {"name": "aegisxlab", "uid": 1000, "groups": ["wheel"], "shell": "/bin/bash",
             "lock_passwd": False, "hashed_passwd": password_hash, "ssh_authorized_keys": [pubkey]},
        ],
        "ssh_keys": {"ed25519_private": host_key.read_text(), "ed25519_public": host_pubkey},
        "runcmd": [["/bin/sh", "-c", "umask 022; printf 'disposable=true\\n' > /etc/aegisx-disposable-lab; "
                    "printf 'purpose=exec-provenance-native-proof\\napproved_by=user\\ndisposable=true\\nmachine_id=%s\\n' "
                    "\"$(cat /etc/machine-id)\" > /etc/aegisx-exec-provenance-lab"]],
    }
    # JSON is valid YAML; no shell interpolation of passwords or key material.
    user_data = PRIVATE / "user-data"
    user_data.write_text("#cloud-config\n" + json.dumps(config))
    meta_data = PRIVATE / "meta-data"
    meta_data.write_text("instance-id: aegisx-native-20261224\nlocal-hostname: aegisx-native-lab\n")
    seed = PRIVATE / "seed.iso"
    if not seed.exists():
        run("cloud-localds", seed, user_data, meta_data)
    overlay = PRIVATE / "native-fedora44.qcow2"
    previous_overlay = DISKS / "native-fedora44.qcow2"
    pidfile = PRIVATE / "qemu.pid"
    if not overlay.exists() and previous_overlay.exists():
        assert not pidfile.exists() or not Path("/proc", pidfile.read_text().strip()).exists(), "Shut down guest before copying its disk"
        copied_overlay = overlay.with_suffix(".copying")
        shutil.copyfile(previous_overlay, copied_overlay)
        with previous_overlay.open("rb") as stream:
            original_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        with copied_overlay.open("rb") as stream:
            copied_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        assert original_digest == copied_digest
        copied_overlay.rename(overlay)
        (DISKS / "disk-migration.json").write_text(json.dumps({"original": str(previous_overlay),
            "active": str(overlay), "sha256": copied_digest, "guest_stopped_during_copy": True}, indent=2))
    if not overlay.exists():
        run("qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", DISKS / IMAGE, overlay, "20G")
    (PRIVATE / "known_hosts").write_text("[127.0.0.1]:22281 " + " ".join(host_pubkey.split()[:2]) + "\n")
    if pidfile.exists() and Path("/proc", pidfile.read_text().strip()).exists():
        print("Guest already running", flush=True)
        return
    run("qemu-system-x86_64", "-name", "aegisx-native-lab", "-machine", "q35,accel=kvm",
        "-cpu", "host", "-m", "1536", "-smp", "2", "-display", "none", "-daemonize",
        "-drive", f"file={overlay},format=qcow2,if=virtio", "-drive", f"file={seed},format=raw,if=virtio,readonly=on",
        "-netdev", "user,id=net0,hostfwd=tcp:127.0.0.1:22281-:22", "-device", "virtio-net-pci,netdev=net0",
        "-serial", f"file:{PRIVATE}/serial.log", "-qmp", f"unix:{PRIVATE}/qmp.sock,server=on,wait=off", "-pidfile", pidfile)
    print("Guest started: KVM, 1536 MiB, 2 vCPUs; SSH on host loopback port 22281", flush=True)


if __name__ == "__main__":
    main()

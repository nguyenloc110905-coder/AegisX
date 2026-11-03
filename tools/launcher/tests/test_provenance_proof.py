import importlib.util
import json
import socket
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[3]
SPEC = importlib.util.spec_from_file_location(
    "provenance_proof", ROOT / "scripts/test-provenance-support.py"
)
PROOF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROOF)


def test_mount_oracle_uses_fd_mount_id_not_userspace_device():
    assert hasattr(PROOF, "kernel_device"), "filesystem-aware proof missing"
    mounts = (
        "10 1 0:32 / / rw - btrfs /dev/fixture rw\n11 1 253:1 / /other rw - ext4 /dev/other rw\n"
    )
    assert PROOF.kernel_device("mnt_id:\t10\n", mounts) == (0, 32)
    assert PROOF.kernel_device("mnt_id:\t11\n", mounts) == (253, 1)


@pytest.mark.parametrize(
    "info,mounts",
    [
        ("", ""),
        ("mnt_id: 10\nmnt_id: 11\n", ""),
        ("mnt_id: 10\n", "10 1 4096:0 / / rw - ext4 /dev/x rw\n"),
        ("mnt_id: 10\n", "10 1 0:32 / / rw - btrfs /dev/x rw\n" * 2),
    ],
)
def test_ambiguous_mount_context_is_not_guessed(info, mounts):
    assert hasattr(PROOF, "kernel_device"), "filesystem-aware proof missing"
    with pytest.raises(RuntimeError):
        PROOF.kernel_device(info, mounts)


def context():
    return {
        "version": 2,
        "state": "available",
        "reason": "none",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "identity_scope": "kernel_inode_superblock",
        "dev_major": 0,
        "dev_minor": 32,
        "inode": 2**64 - 1,
        "file_type": 32768,
        "link_count": 1,
        "filesystem_magic": 2435016766,
    }


@pytest.mark.parametrize(
    "change",
    [
        None,
        {"inode": True},
        {"link_count": True},
        {"version": 2.0},
        {"state": "unknown"},
        {"dev_minor": 34},
        {"inode": 123},
        {"filesystem_magic": 61267},
        {"extra": "unexpected"},
    ],
)
def test_proof_requires_every_exact_scalar_without_bool_coercion(change):
    assert hasattr(PROOF, "validate_context"), "native proof comparison missing"
    if change is None:
        PROOF.validate_context(context(), context())
    else:
        with pytest.raises(RuntimeError):
            PROOF.validate_context({**context(), **change}, context())


def test_packet_codec_reproduces_cross_language_v3_ack():
    assert hasattr(PROOF, "send"), "proof codec missing"
    fixture = json.loads((ROOT / "components/ebpf-helper/protocol/golden-v3.json").read_text())
    vector = next(v for v in fixture["vectors"] if v["name"] == "ack")
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        PROOF.send(left, 100, vector["payload"])
        assert right.recv(16396) == bytes.fromhex(vector["packet_hex"])
    finally:
        left.close()
        right.close()


@pytest.mark.parametrize(
    "version,body",
    [(2, b"{}"), (3, b'{ "x":1}'), (3, b'{"x":1,"x":2}'), (3, b"x" * 16385)],
    ids=["mixed", "noncanonical", "duplicate", "oversized"],
)
def test_proof_rejects_mixed_version_noncanonical_and_oversized_frames(version, body):
    assert hasattr(PROOF, "receive"), "proof codec missing"
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        left.sendall(struct.pack("!4sHHI", b"AGXR", version, 1, len(body)) + body)
        with pytest.raises(RuntimeError):
            PROOF.receive(right)
    finally:
        left.close()
        right.close()


def test_proof_ack_precedes_shutdown_request():
    assert hasattr(PROOF, "acknowledge"), "proof control ordering missing"
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        PROOF.acknowledge(left, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 3, shutdown=True)
        assert struct.unpack("!4sHHI", right.recv(16396)[:12])[2] == 100
        assert struct.unpack("!4sHHI", right.recv(16396)[:12])[2] == 101
    finally:
        left.close()
        right.close()

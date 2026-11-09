import asyncio
import json
import os
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.device import Device

_API_SOURCE = str(Path(__file__).resolve().parents[2] / "src")


@pytest.mark.asyncio
async def test_real_readable_detection_and_status_preserve_json_contract(tmp_path: Path) -> None:
    from aegisx_api.models.detection import Detection
    from aegisx_api.models.event import Event

    url = f"sqlite+aiosqlite:///{tmp_path / 'readable.sqlite3'}"
    engine = create_async_engine(url)
    device, event, detection_id = uuid4(), uuid4(), uuid4()
    now = datetime(2026, 11, 9, 1, 2, 3, tzinfo=UTC)
    raw_reason = "stored reason\n\x1b[2J\u202e"
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine).begin() as session:
        session.add(
            Device(
                id=device,
                external_id=str(device),
                name="fixture",
                os="Linux",
                os_version="test",
                kernel="test",
                architecture="x86_64",
                token_digest=device.hex * 2,
            )
        )
        await session.flush()
        session.add(
            Event(
                id=event,
                device_id=device,
                schema_version=1,
                timestamp=now,
                event_type="process.exec_observed",
                source="process_ebpf",
                severity_hint="normal",
                data={"secret": "NEVER_OUTPUT_RAW"},
                metadata_={},
            )
        )
        await session.flush()
        session.add(
            Detection(
                id=detection_id,
                device_id=device,
                source_event_id=event,
                timestamp=now,
                rule_id="EXEC_FD_PATH",
                severity="low",
                score_contribution=10,
                reason=raw_reason,
                evidence_event_ids=[str(event)],
            )
        )
    await engine.dispose()

    async def invoke(*args: str) -> tuple[int, str]:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "aegisx_api.operator.cli",
            *args,
            cwd=tmp_path,
            env={
                **os.environ,
                "DATABASE_URL": url,
                "PYTHONPATH": _API_SOURCE,
                "AEGISX_AGENT_STATE_DIR": str(tmp_path / "absent"),
            },
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(process.communicate(), 15)
        assert err == b""
        return process.returncode or 0, out.decode()

    expected = {
        "id": str(detection_id),
        "device_id": str(device),
        "source_event_id": str(event),
        "timestamp": now.isoformat(),
        "rule_id": "EXEC_FD_PATH",
        "severity": "low",
        "score_contribution": 10,
        "reason": raw_reason,
    }
    code, raw = await invoke("detections", "--limit", "1", "--json")
    value = json.loads(raw)
    assert code == 0 and value["rows"] == [expected]
    assert list(value) == [
        "version",
        "kind",
        "rows",
        "limit",
        "offset",
        "has_more",
        "order",
        "warning",
    ]
    assert raw == json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n"
    code, out = await invoke("detections", "--limit", "1")
    assert code == 0 and "Điểm đóng góp: 10" in out and "file descriptor" in out
    assert f"aegisx show detection {detection_id}" in out
    assert f"aegisx show event {event}" in out
    assert "NEVER_OUTPUT" not in out and "\x1b" not in out and "\u202e" not in out
    code, out = await invoke("show", "detection", str(detection_id), "--json")
    assert code == 0 and json.loads(out)["item"] == {
        **expected,
        "evidence_event_ids": [str(event)],
        "evidence_has_more": False,
    }
    code, out = await invoke("show", "detection", str(detection_id))
    assert code == 0 and "Điểm đóng góp: 10" in out
    code, out = await invoke("show", "detection", str(uuid4()))
    assert code == 4 and "NOT_FOUND" in out
    code, out = await invoke("detections", "--offset", "1")
    assert code == 0 and "Không có Detection khớp truy vấn" in out
    for command in ("status", "watch"):
        args = ("--count", "1") if command == "watch" else ()
        code, out = await invoke(command, *args)
        assert code == 0 and "Cơ sở dữ liệu: reachable" in out
        assert "Local agent status unavailable or stale" in out
        code, out = await invoke(command, *args, "--json")
        value = json.loads(out)
        assert code == 0 and value["version"] == 1 and value["kind"] == command
        assert value["stored_evidence"]["detections"] == 1
        assert raw_reason not in out and "NEVER_OUTPUT" not in out
        assert out == json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n"


@pytest.mark.asyncio
async def test_real_cli_exec_context_is_exact_bounded_and_explicit_about_legacy(tmp_path):
    from aegisx_api.models.event import Event

    url = f"sqlite+aiosqlite:///{tmp_path / 'provenance-cli.sqlite3'}"
    engine = create_async_engine(url)
    now, device, boot = datetime.now(UTC), uuid4(), uuid4()
    identifiers = [uuid4(), uuid4(), uuid4()]
    context = {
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
        "link_count": 0,
        "filesystem_magic": 2**64 - 1,
    }
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine).begin() as session:
        session.add(
            Device(
                id=device,
                external_id=str(device),
                name="test",
                os="Linux",
                os_version="test",
                kernel="test",
                architecture="x86_64",
                token_digest=device.hex * 2,
            )
        )
        await session.flush()
        for index, identifier in enumerate(identifiers):
            data = {
                "pid": 42,
                "ppid": 1,
                "name": "true",
                "uid": 1000,
                "executable": "/usr/bin/true",
                "executed_at": now.isoformat(),
                "boot_id": str(boot),
                "process_start_time_ns": 100,
                "kernel_event_time_ns": 200,
                "argv": "NEVER_OUTPUT_ARGV",
                "environment": "NEVER_OUTPUT_ENV",
                "file_path": "NEVER_OUTPUT_PATH",
            }
            if index == 0:
                data["exec_file_provenance"] = context
            elif index == 1:
                data["exec_file_provenance"] = {
                    key: value
                    for key, value in context.items()
                    if key not in {"identity_scope", "filesystem_magic"}
                }
                data["exec_file_provenance"]["version"] = 1
            session.add(
                Event(
                    id=identifier,
                    device_id=device,
                    schema_version=1,
                    timestamp=now,
                    event_type="process.exec_observed",
                    source="process_ebpf",
                    severity_hint="normal",
                    data=data,
                    metadata_={"secret": "NEVER_OUTPUT_SECRET"},
                    process_id=42,
                    process_boot_id=boot,
                    process_start_time_ns=100,
                    kernel_event_time_ns=200,
                    executable="/usr/bin/true",
                )
            )
    await engine.dispose()
    for index, identifier in enumerate(identifiers):
        for as_json in [True, False]:
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "aegisx_api.operator.cli",
                "show",
                "event",
                str(identifier),
                *(["--json"] if as_json else []),
                cwd=tmp_path,
                env={**os.environ, "DATABASE_URL": url},
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            output, error = await asyncio.wait_for(process.communicate(), 15)
            assert process.returncode == 0 and error == b""
            text = output.decode()
            assert "NEVER_OUTPUT" not in text
            if as_json:
                item = json.loads(text)["item"]
                assert "data" not in item and "metadata" not in item
                if index == 0:
                    assert item["exec_file_provenance"] == context
                elif index == 1:
                    assert "identity_scope" not in item["exec_file_provenance"]
                    assert "unspecified" in item["exec_file_provenance_note"]
                else:
                    assert "exec_file_provenance" not in item
            elif index == 0:
                assert str(2**64 - 1) in text and "not portable" in text


@pytest.mark.asyncio
async def test_real_cli_json_text_watch_and_not_found(tmp_path: Path) -> None:
    url = f"sqlite+aiosqlite:///{tmp_path / 'read.sqlite3'}"
    engine = create_async_engine(url)
    id_ = uuid4()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine).begin() as session:
        session.add(
            Device(
                id=id_,
                external_id=str(id_),
                name="unsafe\x1b[2J\nDEVICE",
                os="Linux",
                os_version="test",
                kernel="test",
                architecture="x86_64",
                token_digest="SECRET_DIGEST",  # noqa: S106 - deliberately recognizable fixture
                is_active=True,
                last_seen_at=datetime.now(UTC),
            )
        )
    await engine.dispose()

    async def invoke(*args: str) -> tuple[int, str, str]:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "aegisx_api.operator.cli",
            *args,
            cwd=tmp_path,
            env={
                **os.environ,
                "DATABASE_URL": url,
                "AEGISX_AGENT_STATE_DIR": str(tmp_path / "absent"),
            },
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(process.communicate(), 15)
        return process.returncode or 0, out.decode(), err.decode()

    code, out, err = await invoke("devices", "--json")
    assert code == 0 and err == ""
    value = json.loads(out)
    assert value["version"] == 1 and value["rows"][0]["id"] == str(id_)
    assert "SECRET_DIGEST" not in out
    code, out, _ = await invoke("events", "--severity", "high", "--json")
    assert code == 0 and json.loads(out)["rows"] == []
    code, out, _ = await invoke("devices")
    assert code == 0 and "DEVICE" in out and "\x1b" not in out
    code, out, _ = await invoke("show", "device", str(id_), "--json")
    assert code == 0 and json.loads(out)["item"]["id"] == str(id_)
    code, out, _ = await invoke("show", "incident", str(uuid4()), "--json")
    assert code == 4 and json.loads(out)["error"] == "NOT_FOUND"
    code, out, _ = await invoke("status", "--json")
    assert code == 0
    assert "unavailable" in json.loads(out)["local_agent"]
    code, out, _ = await invoke("watch", "--json", "--interval", "2", "--count", "2")
    assert code == 0 and len(out.splitlines()) == 2
    assert all(json.loads(line)["sampled"] for line in out.splitlines())
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "aegisx_api.operator.cli",
        "watch",
        "--json",
        cwd=tmp_path,
        env={**os.environ, "DATABASE_URL": url, "AEGISX_AGENT_STATE_DIR": str(tmp_path / "absent")},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        assert process.stdout is not None
        first = await asyncio.wait_for(process.stdout.readline(), 10)
        assert json.loads(first)["sampled"] is True
        process.send_signal(signal.SIGINT)
        _, error = await asyncio.wait_for(process.communicate(), 5)
        assert process.returncode == 130 and b"Traceback" not in error
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


@pytest.mark.parametrize(
    "args",
    [
        ["events", "--limit", "0"],
        ["events", "--limit", "201"],
        ["events", "--offset", "-1"],
        ["events", "--device", "bad"],
        ["events", "--since", "2026-10-23"],
        ["events", "--severity", "made-up"],
        ["events", "--since", "2026-10-24T00:00:00Z", "--until", "2026-10-23T00:00:00Z"],
        ["devices", "--severity", "high"],
        ["candidates", "--rule", "bad"],
        ["watch", "--interval", "0"],
        ["watch", "--count", "0"],
        ["show", "event", "bad"],
    ],
)
def test_bad_arguments_refuse_before_database(
    args: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegisx_api.operator.cli import main

    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://SECRET:SECRET@bad.invalid/db")
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2


def test_database_error_is_failure_not_empty_success_and_never_leaks_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from aegisx_api.operator.cli import main

    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/MISSING/SECRET.sqlite3")
    assert main(["events", "--json"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["error"] == "QUERY_UNAVAILABLE"
    assert "SECRET" not in captured.out + captured.err


def test_interrupt_is_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    from aegisx_api.operator import cli

    async def interrupted(*_args: object) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_run", interrupted)
    assert cli.main(["watch"]) == 130


@pytest.mark.integration
@pytest.mark.parametrize("failure", ["database", "role"])
def test_real_postgresql_startup_errors_are_sanitized_json(
    failure: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from aegisx_api.operator.cli import main

    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    parsed = urlsplit(url)
    if failure == "database":
        bad = urlunsplit(parsed._replace(path="/CLI_SECRET_MISSING_DATABASE"))
    else:
        host = parsed.netloc.rsplit("@", 1)[-1]
        bad = urlunsplit(parsed._replace(netloc=f"CLI_SECRET_%1B_ROLE@{host}"))
    monkeypatch.setenv("DATABASE_URL", bad)
    assert main(["status", "--json"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out)["error"] == "QUERY_UNAVAILABLE"
    assert "CLI_SECRET" not in captured.out + captured.err
    assert "Traceback" not in captured.err and "\x1b" not in captured.err

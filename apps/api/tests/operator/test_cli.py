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

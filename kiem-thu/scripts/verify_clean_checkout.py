"""Rebuild the sealed candidate in a fresh clone with fresh venvs and test DB.

This checks clean-checkout reproducibility on the existing Linux host, not a
new operating system. It never replaces the coverage or Desktop acceptance gate.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit
import xml.etree.ElementTree as ET
import zipfile

LAB = Path(__file__).resolve().parents[1]
PROJECTS = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}
UNIT = {"api": ["apps/api/tests/detection", "apps/api/tests/correlation/test_engine.py"],
        "agent": ["apps/agent/tests/test_config.py", "apps/agent/tests/test_local_policy.py",
                  "apps/agent/tests/realtime/test_protocol.py"],
        "launcher": ["tools/launcher/tests/test_state.py"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--destination", required=True, type=Path)
    p.add_argument("--uv", required=True, type=Path)
    p.add_argument("--postgres-url-file", required=True, type=Path)
    args = p.parse_args()
    if sys.platform != "linux" or os.getuid() == 0:
        p.error("Use an ordinary Linux user")
    destination = args.destination.resolve()
    if destination.exists():
        p.error("Destination must not exist; no old checkout, venv or cache reuse")
    destination.mkdir(parents=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run_id = "RUN-CLEAN-CHECKOUT-" + stamp
    output = LAB / "results" / run_id
    output.mkdir(parents=True)
    info = {"run_id": run_id, "status": "RUNNING", "utc_start": datetime.now(timezone.utc).isoformat(),
            "scope": "Fresh local Git clone, empty uv cache, three new venvs and new PostgreSQL database on existing WSL host; not a fresh OS",
            "destination": str(destination), "uid": os.getuid(), "steps": [], "suites": {}}
    def save():
        (output / "run.json").write_text(json.dumps(info, indent=2) + "\n")
    def run(name, command, cwd, env=None):
        with (output / (name + ".log")).open("w") as log:
            result = subprocess.run([str(v) for v in command], cwd=cwd, env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
        info["steps"].append({"name": name, "command": [str(v) for v in command], "exit_code": result.returncode})
        save()
        print(name, "exit", result.returncode, flush=True)
        if result.returncode:
            raise RuntimeError(name + " failed; see its log")
    save()
    try:
        clone = destination / "checkout"
        # Trust only this requested Windows checkout in the upload-pack process.
        # Do not change the user's global Git settings.
        import shlex
        upload_pack = "git -c safe.directory=" + shlex.quote(str(LAB.parent / ".git")) + " upload-pack"
        run("clone", ["git", "clone", "--no-local", "--no-hardlinks",
                      "--upload-pack=" + upload_pack, LAB.parent, clone], destination)
        info["checkout_commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=clone, text=True).strip()
        info["checkout_clean"] = not subprocess.check_output(["git", "status", "--porcelain"], cwd=clone, text=True).strip()
        course = clone / "kiem-thu"
        manifest_file = course / "mon-hoc/candidate/manifest.json"
        manifest = json.loads(manifest_file.read_text())
        info["candidate_manifest_sha256"] = hashlib.sha256(manifest_file.read_bytes()).hexdigest()
        source = destination / "source"
        source.mkdir()
        archive = subprocess.check_output(["git", "archive", "--format=zip", manifest["base_commit"]], cwd=clone)
        baseline = json.loads((course / "baseline/source-manifest.json").read_text())
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for item in baseline["files"]:
                data = bundle.read(item["path"])
                if b"\0" not in data:
                    try:
                        data.decode("utf-8")
                    except UnicodeDecodeError:
                        pass
                    else:
                        data = data.replace(b"\r\n", b"\n")
                assert hashlib.sha256(data).hexdigest() == item["linux_sha256"], item["path"]
                target = source / item["path"]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(0o755 if item["executable"] else 0o644)
        run("apply-candidate", ["git", "apply", course / "mon-hoc/candidate/course-fixes.patch"], source)
        def verify_source():
            for item in manifest["files"]:
                assert hashlib.sha256((source / item["path"]).read_bytes()).hexdigest() == item["sha256"], item["path"]
        verify_source()
        info["verified_candidate_files"] = len(manifest["files"])
        uv = args.uv.resolve()
        info["uv_version"] = subprocess.check_output([uv, "--version"], text=True).strip()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AEGISX_", "UV_", "COVERAGE_"))
               and k not in {"VIRTUAL_ENV", "DATABASE_URL", "PYTHONPATH"}}
        env.update(UV_CACHE_DIR=str(destination / "empty-uv-cache"), UV_PYTHON="/usr/bin/python3.12",
                   UV_PYTHON_DOWNLOADS="never", PYTHONDONTWRITEBYTECODE="1")
        for suite, project in PROJECTS.items():
            run("sync-" + suite, [uv, "sync", "--frozen", "--all-groups", "--project", project], source, env)
            interpreter = source / project / ".venv/bin/python"
            assert not (source / project / ".venv").is_symlink()
            run("freeze-" + suite, [uv, "pip", "freeze", "--python", interpreter], source, env)
        # Supplemental tests use sibling packages just as the normal course runner.
        env["PYTHONPATH"] = os.pathsep.join(str(source / pr / "src") for pr in PROJECTS.values())
        admin_url = args.postgres_url_file.read_text().strip()
        assert urlsplit(admin_url).path == "/aegisx_test"
        dbname = "aegisx_clean_" + stamp.replace(".", "_").lower() + "_test"
        script = """import asyncio,asyncpg,os
async def main():
 c=await asyncpg.connect(os.environ['COURSE_ADMIN_URL'].replace('postgresql+asyncpg://','postgresql://'))
 assert await c.fetchval('SELECT current_database()')=='aegisx_test'
 await c.execute('CREATE DATABASE "'+os.environ['COURSE_DB_NAME']+'"')
 await c.close()
asyncio.run(main())
"""
        api_python = source / "apps/api/.venv/bin/python"
        run("create-database", [api_python, "-c", script], source,
            {**env, "COURSE_ADMIN_URL": admin_url, "COURSE_DB_NAME": dbname})
        pg_url = urlunsplit(urlsplit(admin_url)._replace(path="/" + dbname))
        info["database"] = dbname
        for phase in ["unit", "full", "extra"]:
            for suite, project in PROJECTS.items():
                interpreter = source / project / ".venv/bin/python"
                suite_env = dict(env)
                if phase != "unit" and suite == "api":
                    suite_env["AEGISX_TEST_POSTGRES_URL"] = pg_url
                    if phase == "full":
                        run("migration", [interpreter, "-m", "alembic", "-c", source / project / "alembic.ini", "upgrade", "head"],
                            source / project, {**suite_env, "DATABASE_URL": pg_url})
                targets = UNIT[suite] if phase == "unit" else [project + "/tests"]
                if phase == "extra":
                    targets = [str(course / "tests-course" / suite)]
                    if suite in {"api", "agent"}:
                        targets += [str(course / "tests-independent" / suite)]
                name = phase + "-" + suite
                junit = output / (name + "-junit.xml")
                command = [interpreter, "-B", "-m", "pytest", *targets, "-q", "-ra", "-p", "no:cacheprovider",
                           "--maxfail=1", "--junitxml=" + str(junit)]
                if phase == "extra" and suite in {"api", "agent"}:
                    command += ["-o", "asyncio_mode=auto", "-o", "asyncio_default_fixture_loop_scope=function"]
                run(name, command, source, suite_env)
                cases = list(ET.parse(junit).getroot().iter("testcase"))
                counts = {"tests": len(cases), **{tag: sum(c.find(tag) is not None for c in cases)
                                               for tag in ["failure", "error", "skipped"]}}
                counts["passed"] = counts["tests"] - sum(counts[t] for t in ["failure", "error", "skipped"])
                info["suites"][name] = counts
                save()
        verify_source()
        info.update(status="PASS", exit_code=0)
    except Exception as exc:
        info.update(status="FAIL", exit_code=1, error=str(exc))
        print(str(exc), flush=True)
    info["utc_end"] = datetime.now(timezone.utc).isoformat()
    save()
    (LAB / "mon-hoc/latest-clean-checkout.json").write_text(json.dumps(info, indent=2) + "\n")
    print(output, info["status"], flush=True)
    return info["exit_code"]


if __name__ == "__main__":
    sys.exit(main())

"""Execute course candidate tests with JUnit and process-aware branch coverage."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
PROJECTS = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}
UNIT = {"api": ["apps/api/tests/detection", "apps/api/tests/correlation/test_engine.py"],
        "agent": ["apps/agent/tests/test_config.py", "apps/agent/tests/test_local_policy.py", "apps/agent/tests/realtime/test_protocol.py"],
        "launcher": ["tools/launcher/tests/test_state.py"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=["unit", "full", "extra", "measure", "cli-measure"])
    parser.add_argument("--suites", nargs="+", choices=PROJECTS, default=list(PROJECTS))
    parser.add_argument("--coverage-mode", choices=["off", "parent", "subprocess"], default="parent")
    parser.add_argument("--remaining-from", help="Measure only API cases not passed in a recorded partial run")
    args = parser.parse_args()
    if platform.system() != "Linux" or os.getuid() == 0:
        parser.error("Use ordinary Linux test user")
    candidate = Path.home() / "aegisx-course-20261215"
    source = candidate / "source"
    baseline = Path.home() / "aegisx-baseline/source"
    manifest_path = candidate / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    for item in manifest["files"]:
        if hashlib.sha256((source/item["path"]).read_bytes()).hexdigest() != item["sha256"]:
            parser.error("Candidate hash mismatch: " + item["path"])
    for project in PROJECTS.values():
        link = source/project/".venv"
        if not link.exists():
            link.symlink_to(baseline/project/".venv", target_is_directory=True)
    if args.phase in {"full", "measure"}:
        unit = json.loads((LAB / "mon-hoc/latest-unit.json").read_text())
        if unit["exit_code"]:
            parser.error("Unit gate failed")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = LAB / "results" / ("RUN-COURSE-" + args.phase.upper() + "-" + stamp)
    output.mkdir(parents=True)
    metadata = {"run_id": output.name, "phase": args.phase, "base_commit": manifest["base_commit"],
                "candidate_manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
                "source": str(source), "utc_start": datetime.now(timezone.utc).isoformat(),
                "uid": os.getuid(), "platform": platform.platform(), "coverage_mode": args.coverage_mode,
                "status": "running", "suites": {}}
    if args.remaining_from:
        metadata["remaining_from"]=args.remaining_from
    if args.phase == "extra":
        metadata["test_source_files"]={}
        for directory in [LAB/"tests-course",LAB/"tests-independent"]:
            for file in directory.rglob("*"):
                if file.is_file() and file.suffix in {".py",".ini"}:
                    relative=file.relative_to(LAB)
                    metadata["test_source_files"][str(relative)]=hashlib.sha256(file.read_bytes()).hexdigest()
                    copied=output/"test-source"/relative
                    copied.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(file,copied)
    pg_url = (LAB/"work/postgres/url.txt").read_text().strip()
    if args.phase in {"full", "measure"} and "api" in args.suites:
        # Migration tests deliberately create contradictory constraints. An old
        # populated test DB is not a valid fixture: create an empty DB per run.
        import_code = """import asyncio, asyncpg, os
async def main():
    c=await asyncpg.connect(os.environ['COURSE_ADMIN_URL'].replace('postgresql+asyncpg://','postgresql://'))
    assert await c.fetchval('SELECT current_database()') == 'aegisx_test'
    await c.execute('CREATE DATABASE "' + os.environ['COURSE_DB_NAME'] + '"')
    await c.close()
asyncio.run(main())
"""
        dbname = "aegisx_course_" + stamp.replace(".","_").lower() + "_test"
        subprocess.run([str(baseline/"apps/api/.venv/bin/python"),"-c",import_code],
                       env={**os.environ,"COURSE_ADMIN_URL":pg_url,"COURSE_DB_NAME":dbname},check=True)
        pg_url = urlunsplit(urlsplit(pg_url)._replace(path="/"+dbname))
        metadata["database"] = dbname
    def save():
        (output / "run.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    save()
    overall = 0
    for suite in args.suites:
        project = PROJECTS[suite]
        interpreter = baseline / project / ".venv/bin/python"
        config = output / f"{suite}-coveragerc"
        patch = "patch = subprocess\n" if args.coverage_mode == "subprocess" else ""
        config.write_text(f"[run]\nbranch = True\nparallel = True\n{patch}source = {source/project/'src'}\ndata_file = {output}/.coverage-{suite}\n[report]\nshow_missing = True\n", encoding="utf-8")
        env = {k:v for k,v in os.environ.items() if not k.startswith("AEGISX_") and k not in {"DATABASE_URL", "VIRTUAL_ENV", "COVERAGE_PROCESS_START", "COVERAGE_RCFILE"}}
        env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=os.pathsep.join(str(source/p/"src") for p in PROJECTS.values()),
                   COVERAGE_RCFILE=str(config), UV_CACHE_DIR=str(candidate/"cache/uv"))
        if args.phase == "unit":
            targets = UNIT[suite]
        else:
            targets = [str(LAB / "tests-course" / suite)] if args.phase == "extra" else [project + "/tests"]
            if args.phase == "cli-measure":
                if suite != "api":parser.error("cli-measure supports API only")
                targets=["apps/api/tests/operator/test_cli.py","apps/api/tests/operator/test_fd_summary_cli.py"]
            if args.remaining_from:
                if suite != "api" or args.phase != "measure": parser.error("remaining-from is for API measure only")
                full=json.loads((LAB/"mon-hoc/latest-full-api.json").read_text())
                def selectors(file,passed_only=False):
                    result=[]
                    for case in ET.parse(file).getroot().iter("testcase"):
                        if passed_only and any(case.find(tag) is not None for tag in ["failure","error"]):continue
                        result.append(project+"/"+case.get("classname").replace(".","/")+".py::"+case.get("name"))
                    return result
                all_cases=selectors(LAB/"results"/full["run_id"]/"api-junit.xml")
                done=set(selectors(LAB/"results"/args.remaining_from/"api-junit.xml",True))
                targets=[case for case in all_cases if case not in done]
                metadata["remaining_case_count"]=len(targets)
            if args.phase == "extra" and suite in {"api", "agent"}:
                targets.append(str(LAB / "tests-independent" / suite))
            if suite == "api":
                env["AEGISX_TEST_POSTGRES_URL"] = pg_url
                if args.phase in {"full", "measure"}:
                    with (output/"migration.log").open("w") as log:
                        migration = subprocess.run([str(interpreter),"-m","alembic","-c",str(source/project/"alembic.ini"),"upgrade","head"],
                            cwd=source/project,env={**env,"DATABASE_URL":pg_url},stdout=log,stderr=subprocess.STDOUT)
                    if migration.returncode:
                        raise SystemExit("Migration setup failed; see " + str(output/"migration.log"))
        prefix = [str(interpreter), "-B", "-m", "pytest"] if args.coverage_mode == "off" else [str(interpreter), "-B", "-m", "coverage", "run", "-m", "pytest"]
        command = [*prefix, *targets,
                   "-q", "-ra", "-p", "no:cacheprovider", "--maxfail=1", "--durations=10", "--junitxml="+str(output/f"{suite}-junit.xml")]
        if args.phase == "extra" and suite in {"api", "agent"}:
            command += ["-o", "asyncio_mode=auto", "-o", "asyncio_default_fixture_loop_scope=function"]
        info = {"command": command, "cwd": str(source), "status": "running"}
        metadata["suites"][suite] = info
        save()
        print("Running", args.phase, suite, output, flush=True)
        with (output/f"{suite}-console.log").open("w", encoding="utf-8") as log:
            code = subprocess.run(command, cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        info.update(exit_code=code, status="completed")
        overall = overall or code
        junit = output/f"{suite}-junit.xml"
        if junit.exists():
            suites = list(ET.parse(junit).getroot().iter("testsuite"))
            info["junit"] = {k:sum(int(s.get(k,0)) for s in suites) for k in ["tests","failures","errors","skipped"]}
            j = info["junit"]
            j["passed"] = j["tests"]-j["failures"]-j["errors"]-j["skipped"]
        for report in ([] if args.coverage_mode == "off" else ["combine", "json", "xml", "html"]):
            cmd = [str(interpreter), "-m", "coverage", report]
            if report == "json" or report == "xml":
                cmd += ["-o", str(output/f"{suite}-coverage.{report}")]
            elif report == "html":
                cmd += ["-d", str(output/f"{suite}-coverage")]
            with (output/f"{suite}-coverage-{report}.log").open("w") as log:
                info["coverage_"+report+"_exit"] = subprocess.run(cmd,cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT).returncode
        print(suite, info.get("junit"), "exit",code,flush=True)
        save()
        (LAB / "mon-hoc" / f"latest-{args.phase}-{suite}.json").write_text(json.dumps({**metadata,"suite":suite}, indent=2),encoding="utf-8")
        if code:
            break
    metadata.update(status="completed", exit_code=overall, utc_end=datetime.now(timezone.utc).isoformat())
    save()
    (LAB / "mon-hoc" / f"latest-{args.phase}.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return overall


if __name__ == "__main__":
    sys.exit(main())

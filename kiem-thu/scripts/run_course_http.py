"""Serve candidate API on loopback with a fresh dedicated course database."""
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit, urlunsplit

LAB = Path(__file__).resolve().parents[1]


async def create(url, name):
    import asyncpg
    connection = await asyncpg.connect(url.replace("postgresql+asyncpg://","postgresql://"))
    try:
        assert await connection.fetchval("SELECT current_database()") == "aegisx_test"
        await connection.execute('CREATE DATABASE "' + name + '"')
    finally:
        await connection.close()


def main():
    from course_coverage_gate import require_coverage_gate
    coverage_gate=require_coverage_gate()
    for suite in ["api","agent","launcher"]:
        path=LAB/"mon-hoc"/f"latest-full-{suite}.json"
        info=json.loads(path.read_text())
        if info["suites"][suite]["exit_code"]:
            raise SystemExit("Functional gate failed: " + suite)
    candidate=Path.home()/"aegisx-course-20261215"
    source=candidate/"source"
    import hashlib
    manifest=json.loads((LAB/"mon-hoc/candidate/manifest.json").read_text())
    for item in manifest["files"]:
        if hashlib.sha256((source/item["path"]).read_bytes()).hexdigest() != item["sha256"]:
            raise SystemExit("Candidate source changed: " + item["path"])
    url=(LAB/"work/postgres/url.txt").read_text().strip()
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    name="aegisx_course_http_"+stamp.lower()+"_test"
    asyncio.run(create(url,name))
    url=urlunsplit(urlsplit(url)._replace(path="/"+name))
    env={k:v for k,v in os.environ.items() if not k.startswith("AEGISX_") and k not in {"COVERAGE_PROCESS_START","COVERAGE_RCFILE","VIRTUAL_ENV","DATABASE_URL"}}
    env.update(DATABASE_URL=url,AEGISX_ENV="test",PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=os.pathsep.join(str(source/p/"src") for p in ["apps/api","apps/agent","tools/launcher"]))
    folder=LAB/"work/course-http"
    folder.mkdir(parents=True,exist_ok=True)
    with (folder/"migration.log").open("w") as log:
        subprocess.run([sys.executable,"-m","alembic","-c",str(source/"apps/api/alembic.ini"),"upgrade","head"],cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    private=candidate/"http"
    private.mkdir(mode=0o700,exist_ok=True)
    (private/"private-url.txt").write_text(url)
    (private/"private-url.txt").chmod(0o600)
    public={"database":name,"base_url":"http://127.0.0.1:8765","source":str(source),
            "candidate_manifest_sha256":coverage_gate["candidate_manifest_sha256"],
            "unit_integration_coverage_gate":coverage_gate["run_id"],
            "started_utc":datetime.now(timezone.utc).isoformat(),"batch_limit":100,"coverage":False}
    (LAB/"mon-hoc/http-server.json").write_text(json.dumps(public,indent=2))
    print(json.dumps(public),flush=True)
    os.chdir(source)
    os.execve(sys.executable,[sys.executable,"-B","-m","uvicorn","aegisx_api.main:app","--host","127.0.0.1","--port","8765"],env)


if __name__ == "__main__":
    main()

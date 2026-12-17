"""Run local Newman or bounded k6 only after prerequisite course gates pass."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET

LAB=Path(__file__).resolve().parents[1]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=["api","smoke","load"])
    args=p.parse_args()
    from course_coverage_gate import require_coverage_gate
    coverage_gate=require_coverage_gate()
    for suite in ["api","agent","launcher"]:
        item=json.loads((LAB/"mon-hoc"/f"latest-full-{suite}.json").read_text())
        if item["suites"][suite]["exit_code"]: p.error("Functional gate failed: "+suite)
    if args.phase != "api":
        from course_coverage_gate import require_postman_desktop_gate
        api=require_postman_desktop_gate(coverage_gate=coverage_gate)
        e2e=json.loads((LAB/"mon-hoc/latest-e2e.json").read_text())
        if api["exit_code"] or e2e["status"] != "PASS": p.error("API/E2E gate failed")
        if any(item.get("unit_integration_coverage_gate") != coverage_gate["run_id"]
               for item in [api,e2e]):
            p.error("API/E2E evidence predates the current coverage gate; rerun in order")
        if args.phase == "load" and json.loads((LAB/"mon-hoc/latest-smoke.json").read_text())["exit_code"]:
            p.error("Smoke gate failed")
        if args.phase == "load" and json.loads((LAB/"mon-hoc/latest-smoke.json").read_text()).get("unit_integration_coverage_gate") != coverage_gate["run_id"]:
            p.error("Smoke evidence predates the current coverage gate")
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output=LAB/"results"/("RUN-COURSE-"+args.phase.upper()+"-"+stamp)
    output.mkdir(parents=True)
    tools=LAB/"work/course-tools"
    windows=platform.system() == "Windows"
    if args.phase == "api":
        # Invoke JS directly: no shell interpolation of command arguments.
        binary="node"
        cli=tools/"node_modules/newman/bin/newman.js"
        command=[binary,str(cli),"run",str(LAB/"mon-hoc/api/AegisX.postman_collection.json"),
                 "-e",str(LAB/"mon-hoc/api/local.postman_environment.json"),"--bail","-r","cli,junit",
                 "--reporter-junit-export",str(output/"newman-junit.xml")]
        suite="newman"
        version=subprocess.check_output([binary,str(cli),"--version"],text=True).strip()
    else:
        binary=str(tools/"k6-2.4.0/k6-v2.4.0-windows-amd64/k6.exe") if windows else "k6"
        command=[binary,"run","-e","VUS="+("1" if args.phase == "smoke" else "5"),
                 "-e","DURATION="+("10s" if args.phase == "smoke" else "30s"),
                 "-e","REPORT_DIR="+str(output),"--out","json="+str(output/"metrics.json"),
                 str(LAB/"mon-hoc/performance/ingestion.js")]
        suite="k6"
        version=subprocess.check_output([binary,"version"],text=True).strip()
    server=json.loads((LAB/"mon-hoc/http-server.json").read_text())
    if server.get("candidate_manifest_sha256") != coverage_gate["candidate_manifest_sha256"] or server.get("unit_integration_coverage_gate") != coverage_gate["run_id"]:
        p.error("HTTP server does not match the current candidate/coverage gate; start it with run_course_http.py")
    info={"run_id":output.name,"phase":args.phase,"utc_start":datetime.now(timezone.utc).isoformat(),
          "unit_integration_coverage_gate":coverage_gate["run_id"],
          "platform":platform.platform(),"server":server,"tool_version":version,"command":command,
          "status":"running","suites":{suite:{"status":"running"}}}
    manifest=LAB/"mon-hoc/candidate/manifest.json"
    import hashlib
    info["candidate_manifest_sha256"]=hashlib.sha256(manifest.read_bytes()).hexdigest()
    def save(): (output/"run.json").write_text(json.dumps(info,indent=2),encoding="utf-8")
    save()
    with (output/"console.log").open("w",encoding="utf-8") as log:
        code=subprocess.run(command,cwd=LAB.parent,stdout=log,stderr=subprocess.STDOUT).returncode
    detail=info["suites"][suite]
    detail.update(status="completed",exit_code=code)
    junit=output/"newman-junit.xml"
    if junit.exists():
        cases=list(ET.parse(junit).getroot().iter("testcase"))
        detail["junit"]={"tests":len(cases),"failures":sum(c.find("failure") is not None for c in cases),
                         "errors":sum(c.find("error") is not None for c in cases),"skipped":0}
        j=detail["junit"]; j["passed"]=j["tests"]-j["failures"]-j["errors"]
    summary=output/"summary.json"
    if summary.exists():
        metrics=json.loads(summary.read_text())
        info["metrics"]={k:v for k,v in metrics.items() if k != "k6"}
    info.update(status="completed",exit_code=code,utc_end=datetime.now(timezone.utc).isoformat())
    save()
    # Desktop is mandatory for course acceptance; Newman remains separate automation evidence.
    latest="latest-newman.json" if args.phase == "api" else f"latest-{args.phase}.json"
    (LAB/"mon-hoc"/latest).write_text(json.dumps(info,indent=2),encoding="utf-8")
    print(output,"exit",code)
    return code


if __name__ == "__main__": sys.exit(main())

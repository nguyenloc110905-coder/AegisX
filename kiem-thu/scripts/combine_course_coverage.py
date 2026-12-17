"""Combine only matching-candidate coverage datasets, retaining originals."""
import argparse
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess

LAB=Path(__file__).resolve().parents[1]
PROJECTS={"api":"apps/api","agent":"apps/agent","launcher":"tools/launcher"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suites",nargs="+",choices=PROJECTS,default=list(PROJECTS))
    parser.add_argument("--unit-integration-only",action="store_true",
                        help="Build strict pre-API gate; exclude standalone CLI coverage and partial/retest datasets")
    args=parser.parse_args()
    if args.unit_integration_only and set(args.suites) != set(PROJECTS):
        parser.error("The Unit/Integration gate requires all three packages")
    manifest=LAB/"mon-hoc/candidate/manifest.json"
    fingerprint=hashlib.sha256(manifest.read_bytes()).hexdigest()
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    out=LAB/"results"/("RUN-COURSE-COVERAGE-"+stamp);out.mkdir(parents=True)
    current_manifest=json.loads(manifest.read_text())
    def production(info):
        return sorted((f["path"],f["sha256"]) for f in info["files"] if "/tests/" not in f["path"])
    manifests={hashlib.sha256(p.read_bytes()).hexdigest():json.loads(p.read_text()) for p in manifest.parent.glob("manifest*.json")}
    def compatible(info):
        if args.unit_integration_only:
            if info["candidate_manifest_sha256"] != fingerprint or info.get("remaining_from"):
                raise SystemExit("BLOCKED: strict Unit/Integration gate needs complete successful datasets on the exact current revision; rerun Unit/measure/extra")
        prior=manifests.get(info["candidate_manifest_sha256"])
        assert prior is not None,"Unknown candidate manifest"
        assert production(prior) == production(current_manifest),"Product files differ; cannot combine"
    summary={"run_id":out.name,"candidate_manifest_sha256":fingerprint,"scope":"complete Python src of API/agent/launcher; branch instrumentation; product bytes verified identical across test-only fixture revisions", "components":{}}
    if args.unit_integration_only:
        summary.update(stage="UNIT_INTEGRATION_ONLY",gate_evidence=[],test_source_files={})
        summary["scope"]="complete Python src; Unit/full regression/component tests on the exact same candidate; no standalone CLI-measure, Newman, E2E or k6 datasets"
    def seal(path):
        if args.unit_integration_only:
            summary["gate_evidence"].append({"path":path.relative_to(LAB).as_posix(),
                "sha256":hashlib.sha256(path.read_bytes()).hexdigest()})
    for suite in args.suites:
        datasets=[]
        for phase in ["unit","measure","extra"]:
            path=LAB/"mon-hoc"/f"latest-{phase}-{suite}.json"
            if not path.exists(): path=LAB/"mon-hoc"/f"latest-{phase}.json"
            pointer=path
            info=json.loads(path.read_text())
            if args.unit_integration_only:
                # Read completed run metadata rather than the per-suite pointer saved mid-run.
                path=LAB/"results"/info["run_id"]/"run.json"
                info=json.loads(path.read_text())
            compatible(info)
            if suite not in info["suites"] or info["suites"][suite]["exit_code"]:
                raise SystemExit("Dataset not successful: "+str(path))
            data=LAB/"results"/info["run_id"]/(".coverage-"+suite)
            assert data.exists(),data
            datasets.append(data)
            if args.unit_integration_only:
                j=info["suites"][suite]["junit"]
                assert info["status"] == "completed" and info["exit_code"] == 0
                assert j["tests"] > 0 and not j["failures"] and not j["errors"]
                if phase == "measure":
                    full=json.loads((LAB/"mon-hoc/latest-full.json").read_text())
                    assert j["tests"] == full["suites"][suite]["junit"]["tests"], "Incomplete integration measurement"
                if phase == "extra":
                    for name,digest in info["test_source_files"].items():
                        assert hashlib.sha256((LAB/name).read_bytes()).hexdigest() == digest, "Supplemental tests changed"
                        summary["test_source_files"][name]=digest
                seal(pointer);seal(path);seal(data)
            if phase == "measure" and info.get("remaining_from"):
                prior=LAB/"results"/info["remaining_from"]
                prior_info=json.loads((prior/"run.json").read_text())
                compatible(prior_info)
                import xml.etree.ElementTree as ET
                failures=[c.get("name") for c in ET.parse(prior/(suite+"-junit.xml")).getroot().iter("testcase") if c.find("failure") is not None or c.find("error") is not None]
                assert failures == ["test_frozen_incident_gets_no_new_evidence_and_new_candidate_creates_open_incident"]
                datasets.append(prior/(".coverage-"+suite))
                summary["resolved_fixture_measurement"]={"partial":prior.name,"remaining_and_retest":info["run_id"],"test_fix":"TEST-011 explicit await session.refresh before len(candidates)","old_failure_retained":True}
        if not args.unit_integration_only and suite == "api" and (LAB/"mon-hoc/latest-cli-measure-api.json").exists():
            cli=json.loads((LAB/"mon-hoc/latest-cli-measure-api.json").read_text())
            compatible(cli)
            assert cli["suites"]["api"]["exit_code"] == 0
            datasets.append(LAB/"results"/cli["run_id"]/".coverage-api")
        interpreter=Path.home()/"aegisx-baseline/source"/PROJECTS[suite]/".venv/bin/python"
        source=Path.home()/"aegisx-course-20261215/source"/PROJECTS[suite]/"src"
        config=out/(suite+"-coveragerc")
        config.write_text(f"[run]\nbranch = True\nsource = {source}\ndata_file = {out}/.coverage-{suite}\n",encoding="utf-8")
        env={**os.environ,"COVERAGE_RCFILE":str(config)}
        for action in ["combine","json","xml","html"]:
            command=[str(interpreter),"-m","coverage",action]
            if action == "combine": command += ["--keep",*map(str,datasets)]
            elif action == "html": command += ["-d",str(out/(suite+"-coverage"))]
            else: command += ["-o",str(out/(suite+"-coverage."+action))]
            with (out/(suite+"-"+action+".log")).open("w") as log:
                subprocess.run(command,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
        totals=json.loads((out/(suite+"-coverage.json")).read_text())["totals"]
        seal(out/(suite+"-coverage.json"))
        line=100*totals["covered_lines"]/totals["num_statements"]
        branch=100*totals["covered_branches"]/totals["num_branches"]
        summary["components"][suite]={"line_percent":line,"branch_percent":branch,
            "line_above_90":line>90,"branch_above_90":branch>90,"totals":totals,
            "inputs":[str(p.parent.name) for p in datasets],"evidence":str(out.relative_to(LAB))}
    (out/"summary.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
    latest="latest-unit-integration-coverage.json" if args.unit_integration_only else "latest-coverage.json"
    (LAB/"mon-hoc"/latest).write_text(json.dumps(summary,indent=2),encoding="utf-8")
    if args.unit_integration_only:
        from course_coverage_gate import require_coverage_gate
        require_coverage_gate()
    print(json.dumps(summary,indent=2))


if __name__ == "__main__": main()

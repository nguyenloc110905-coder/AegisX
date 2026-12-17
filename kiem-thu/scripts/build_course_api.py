"""Build a token-free Postman 2.1 collection; refuse to overwrite edited assets."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "mon-hoc" / "api"


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    targets = [ROOT / "AegisX.postman_collection.json", ROOT / "local.postman_environment.json"]
    if any(p.exists() for p in targets):
        raise SystemExit("Assets exist; preserve user edits. Edit JSON directly.")
    items = []

    def request(case, title, method, path, status, body=None, auth=False, before=(), after=()):
        tests = [f"pm.test('{case}: HTTP {status}', () => pm.response.to.have.status({status}));", *after]
        req = {"method": method, "header": [{"key": "Content-Type", "value": "application/json"}],
               "url": "{{baseUrl}}" + path}
        if auth:
            req["header"].append({"key": "Authorization", "value": "Bearer {{deviceToken}}"})
        if body is not None:
            req["body"] = {"mode": "raw", "raw": body, "options": {"raw": {"language": "json"}}}
        events = [{"listen": "test", "script": {"type": "text/javascript", "exec": tests}}]
        if before:
            events.insert(0, {"listen": "prerequest", "script": {"type": "text/javascript", "exec": list(before)}})
        items.append({"name": f"{case} {title}", "request": req, "event": events})

    event_factory = """function makeEvent() {
  const now = new Date().toISOString();
  return {id: pm.variables.replaceIn('{{$guid}}'), schema_version: 1, timestamp: now,
    event_type: 'process.started', source: 'process_collector', severity_hint: 'normal',
    data: {pid: 4242, ppid: 1, name: 'python', executable: '/usr/bin/python3',
      user: 'student', command_line: ['python3', 'course_demo.py'], started_at: now}, metadata: {}};
}"""
    request("COURSE-API-01", "Liveness", "GET", "/health/live", 200,
            before=["pm.collectionVariables.unset('deviceToken');",
                    "pm.collectionVariables.unset('singlePayload');",
                    "if (pm.environment.get('expectedBatchLimit') !== '100') throw new Error('Suite requires verified server default batch limit=100');"],
            after=["pm.test('Live body', () => pm.expect(pm.response.json()).to.eql({status:'ok'}));"])
    request("COURSE-API-02", "Readiness", "GET", "/health/ready", 200,
            after=["pm.test('Ready body', () => pm.expect(pm.response.json()).to.eql({status:'ready'}));"])
    registration = {"external_id": "course-{{$guid}}", "name": "Course synthetic device", "os": "Linux",
                    "os_version": "test", "kernel": "test", "architecture": "x86_64"}
    request("COURSE-API-03", "Register", "POST", "/api/v1/devices/register", 201,
            json.dumps(registration), after=[
                "pm.test('Token issued', () => pm.expect(pm.response.json().token).to.be.a('string').and.not.empty);",
                "if (pm.response.code === 201) pm.collectionVariables.set('deviceToken', pm.response.json().token);"])
    request("COURSE-API-04", "Invalid token", "POST", "/api/v1/telemetry/events", 401,
            "{{payload}}", before=[event_factory, "pm.variables.set('payload', JSON.stringify({events:[makeEvent()]}));"],
            after=["pm.test('Auth error', () => pm.expect(pm.response.json().detail.code).to.eql('invalid_device_token'));"])
    # Explicit invalid bearer token; do not inherit collection auth.
    items[-1]["request"]["header"].append({"key": "Authorization", "value": "Bearer invalid-course-token"})
    request("COURSE-API-05", "Ingest new UUID", "POST", "/api/v1/telemetry/events", 202, "{{payload}}", True,
            [event_factory, "const p = JSON.stringify({events:[makeEvent()]}); pm.collectionVariables.set('singlePayload',p); pm.variables.set('payload',p);"],
            ["pm.test('One accepted', () => pm.expect(pm.response.json()).to.eql({accepted:1,duplicates:0}));"])
    request("COURSE-API-06", "Replay UUID", "POST", "/api/v1/telemetry/events", 202, "{{singlePayload}}", True,
            after=["pm.test('Idempotent replay', () => pm.expect(pm.response.json()).to.eql({accepted:0,duplicates:1}));"])
    for number, count in [(7, 99), (8, 100), (9, 101)]:
        after = ([f"pm.test('All accepted', () => pm.expect(pm.response.json()).to.eql({{accepted:{count},duplicates:0}}));"]
                 if count <= 100 else ["pm.test('Batch limit error', () => pm.expect(pm.response.json().detail).to.eql({code:'telemetry_batch_too_large',limit:100}));"])
        request(f"COURSE-API-{number:02}", f"BVA size={count}", "POST", "/api/v1/telemetry/events",
                202 if count <= 100 else 422, "{{payload}}", True,
                [event_factory, f"pm.variables.set('payload',JSON.stringify({{events:Array.from({{length:{count}}},makeEvent)}}));"], after)
    request("COURSE-API-10", "Empty batch", "POST", "/api/v1/telemetry/events", 422, '{"events":[]}', True)
    collection = {"info": {"name": "AegisX course API - NOT RUN until recorded",
                            "description": "Run in order against dedicated test server; default batch limit 100. Runtime token is kept only in collection variables; do not export runtime environment or unsanitized reports.",
                            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                  "item": items}
    environment = {"name": "AegisX local synthetic test", "values": [
        {"key": "baseUrl", "value": "http://127.0.0.1:8765", "enabled": True},
        {"key": "expectedBatchLimit", "value": "100", "enabled": True}],
        "_postman_variable_scope": "environment"}
    for path, obj in zip(targets, [collection, environment]):
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(path)


if __name__ == "__main__":
    main()

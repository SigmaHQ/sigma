"""Replay the generated EQL on a disposable index. Set ELASTICSEARCH_URL to a local test node."""
import json
import os
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import uuid4

from sigma.backends.elasticsearch import EqlBackend
from sigma.collection import SigmaCollection

from reference_mapping import destination_port


HERE = Path(__file__).resolve().parent
RULE = HERE.parents[4] / "rules/network/firewall" / (HERE.name + ".yml")
FIXTURE = HERE / "f6071db2-6fc1-5383-8dbf-29383b08693e.ndjson"


def request(method, path, body=None, *, ndjson=False):
    url = os.environ.get("ELASTICSEARCH_URL", "http://127.0.0.1:9200").rstrip("/") + path
    data = None if body is None else (body if ndjson else json.dumps(body)).encode()
    headers = {"Content-Type": "application/x-ndjson" if ndjson else "application/json"}
    try:
        with urlopen(Request(url, data=data, headers=headers, method=method), timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"{method} {path}: {error.code} {error.read().decode()}") from error


class PortQueryTest(unittest.TestCase):
    def test_generated_eql_returns_expected_permits(self):
        query, = EqlBackend().convert(SigmaCollection.from_yaml(RULE.read_text(encoding="utf-8")))
        index = "/sigma-ics-eql-" + uuid4().hex
        fields = {key: {"type": "keyword"} for key in ("direction", "transport", "src_ip_scope", "firewall_verdict")}
        fields.update({"dst_port": {"type": "integer"}, "src_ip": {"type": "ip"}, "@timestamp": {"type": "date"},
                       "event.category": {"type": "keyword"}})
        request("PUT", index, {"mappings": {"properties": fields}})
        self.addCleanup(request, "DELETE", index)
        events = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]
        for raw, allowed in [("00502", True), ([501, 503], False), ([502, 503], False),
                             (502.9, False), ("502.9", False)]:
            events.append(dict(case_id=f"raw-{raw!r}", expected_match=allowed, dst_port=raw, direction="inbound",
                               transport="tcp", src_ip="8.8.8.8", src_ip_scope="public", firewall_verdict="allow"))
        lines, expected = [], set()
        for event in events:
            case_id = event.pop("case_id")
            if event.pop("expected_match"):
                expected.add(case_id)
            port = destination_port(event.pop("dst_port", None))
            if port is not None:
                event["dst_port"] = port
            event.update({"@timestamp": "2026-12-10T00:00:00Z", "event": {"category": "network"}})
            lines.extend((json.dumps({"create": {"_id": case_id}}), json.dumps(event)))
        response = request("POST", index + "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
        self.assertFalse(response["errors"], response)
        result = request("POST", index + "/_eql/search", {"query": query, "size": len(events)})
        self.assertFalse(result["timed_out"] or result.get("is_partial") or result.get("is_running"))
        self.assertCountEqual((hit["_id"] for hit in result["hits"]["events"]), expected)


if __name__ == "__main__":
    unittest.main()

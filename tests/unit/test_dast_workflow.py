import copy
import json
from pathlib import Path

import pytest

from services.dast.operations import compile_operations
from services.dast.workflow import compile_workflow, execute, valid_evidence

SPEC = json.loads(Path("tests/fixtures/dast/stateful-orders.json").read_text())


def test_undefined_and_forward_references_rejected_before_execution():
    spec = copy.deepcopy(SPEC)
    spec["x-asoc-workflow"]["steps"][0]["headers"] = {"X-Test": "{{notDefined}}"}
    with pytest.raises(ValueError, match="Шаг 1: неизвестные переменные: notDefined"):
        compile_workflow(spec)
    spec["x-asoc-workflow"]["steps"][0]["headers"] = {"X-Test": "{{orderId}}"}
    with pytest.raises(ValueError, match="orderId"):
        compile_workflow(spec)


class Boundary:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def identity(self):
        pass

    def fetch(self, target, method, headers, body):
        self.calls.append((target, method, headers, body))
        status, headers, body = next(self.responses)
        return status, headers, json.dumps(body).encode(), 1


def test_stateful_values_json_header_typed_body_assertions_and_expected_404():
    boundary = Boundary(
        [
            (201, [("X-Revision", "rev-secret")], {"id": 321, "name": "ASOC acceptance"}),
            (200, [], {"id": 321}),
            (200, [], {"name": "Updated ASOC acceptance"}),
            (204, [], None),
            (404, [], {"error": "not_found"}),
        ]
    )
    ops, skipped = compile_operations(SPEC)
    result = execute(ops, SPEC["x-asoc-workflow"]["variables"], boundary)
    assert not skipped and all(s["outcome"] == "passed" for s in result)
    assert valid_evidence(result, ops)
    assert boundary.calls[1][0] == "/orders/321?revision=rev-secret"
    assert boundary.calls[1][2]["X-Revision"] == "rev-secret"
    assert json.loads(boundary.calls[2][3]) == {"name": "Updated ASOC acceptance"}
    assert "rev-secret" not in json.dumps(result) and "321" not in json.dumps(result)
    assert "orderId" not in SPEC["x-asoc-workflow"]["variables"]
    result[0]["assertions"] = []
    assert not valid_evidence(result, ops)


def test_failure_stops_dependent_steps_but_runs_cleanup():
    boundary = Boundary(
        [
            (201, [("X-Revision", "r")], {"id": 3, "name": "ASOC acceptance"}),
            (200, [], {"id": 999}),
            (204, [], None),
        ]
    )
    ops = compile_workflow(SPEC)
    result = execute(ops, SPEC["x-asoc-workflow"]["variables"], boundary)
    assert [s["outcome"] for s in result] == ["passed", "failed", "skipped", "passed", "skipped"]
    assert result[1]["diagnostic"] == "assertion_failed"
    assert [c[1] for c in boundary.calls] == ["POST", "GET", "DELETE"]
    assert valid_evidence(result, ops)


@pytest.mark.parametrize(
    "value", ["../logout", "%2e%2e%2flogout", "//outside.test", "a\\b", "\r\nHost: bad"]
)
def test_response_cannot_escape_path_or_leak_in_diagnostic(value):
    spec = copy.deepcopy(SPEC)
    spec["x-asoc-workflow"]["steps"] = spec["x-asoc-workflow"]["steps"][:2]
    boundary = Boundary([(201, [("X-Revision", "r")], {"id": value, "name": "ASOC acceptance"})])
    result = execute(compile_workflow(spec), spec["x-asoc-workflow"]["variables"], boundary)
    assert result[1]["diagnostic"] == "request_scope"
    assert len(boundary.calls) == 1
    assert value not in json.dumps(result)


def test_missing_extraction_and_variable_are_explicit_no_request_sent():
    boundary = Boundary([(201, [("X-Revision", "r")], {"name": "ASOC acceptance"})])
    ops = compile_workflow(SPEC)
    result = execute(ops, SPEC["x-asoc-workflow"]["variables"], boundary)
    assert result[0]["diagnostic"] == "extraction_failed"
    assert result[3]["diagnostic"] == "missing_variable"
    assert valid_evidence(result, ops)
    assert len(boundary.calls) == 1


def test_optional_extraction_continue_and_header_injection():
    spec = copy.deepcopy(SPEC)
    steps = spec["x-asoc-workflow"]["steps"]
    steps[0]["extract"]["optional"] = {
        "source": "json",
        "pointer": "/absent",
        "required": False,
        "default": 12,
    }
    steps[1]["on_failure"] = "continue"
    spec["x-asoc-workflow"]["steps"] = steps[:3]
    boundary = Boundary(
        [
            (201, [("X-Revision", "bad\r\nX-Leak: secret")], {"id": 2, "name": "ASOC acceptance"}),
            (200, [], {"name": "Updated ASOC acceptance"}),
        ]
    )
    result = execute(compile_workflow(spec), spec["x-asoc-workflow"]["variables"], boundary)
    assert [s["outcome"] for s in result] == ["passed", "failed", "passed"]
    assert result[1]["diagnostic"] == "invalid_headers"
    assert len(boundary.calls) == 2


def test_spec_rejects_origin_auth_unknown_methods_unbounded_steps():
    for update in [
        {"path": "https://outside.test"},
        {"headers": {"Authorization": "{{token}}"}},
        {"method": "CONNECT"},
        {"extract": {"x": {"source": "json", "pointer": "$.id"}}},
    ]:
        spec = copy.deepcopy(SPEC)
        spec["x-asoc-workflow"]["steps"][0].update(update)
        with pytest.raises(ValueError):
            compile_workflow(spec)

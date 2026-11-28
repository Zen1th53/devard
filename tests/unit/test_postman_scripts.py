import pytest

from services.dast.postman_scripts import run


def test_response_extraction_and_assertion():
    result = run(
        [
            'const value=pm.response.json(); pm.environment.set("id",value.id); pm.test("ok",()=>pm.expect(value.id).to.equal(42));'
        ],
        {},
        {"status": 200, "headers": [], "body": '{"id":42}'},
    )
    assert result == {"id": 42}


@pytest.mark.parametrize(
    "script",
    [
        "while(true){}",
        'require("fs").readFileSync("/etc/passwd")',
        'fetch("https://example.com")',
        'pm.test("bad",()=>pm.expect(1).to.equal(2));',
    ],
)
def test_failures_are_bounded_and_sanitized(script):
    with pytest.raises(ValueError, match="script_"):
        run([script], {})


def test_import_keeps_initial_variables_dynamic_for_hooks():
    from core.postman import SCHEMAS, convert

    from services.dast.workflow import compile_workflow, execute

    collection = {
        "info": {"schema": sorted(SCHEMAS)[0]},
        "variable": [{"key": "id", "value": 12}],
        "event": [{"listen": "prerequest", "script": {"exec": ["pm.variables.set('id',42);"]}}],
        "item": [
            {
                "name": "dynamic",
                "request": {"method": "GET", "url": "https://example.test/path?id={{id}}"},
            }
        ],
    }
    spec = convert(collection, {}, "https://example.test")

    class Boundary:
        def identity(self):
            pass

        def fetch(self, target, *args):
            assert target == "/path?id=42"
            return 200, [], b"{}", None

    result = execute(compile_workflow(spec), spec["x-asoc-workflow"]["variables"], Boundary())
    assert result[0]["outcome"] == "passed"

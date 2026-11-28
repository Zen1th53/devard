import pytest

from services.dast.operations import compile_operations


def test_openapi_body_refs_and_all_methods():
    spec = {
        "components": {
            "schemas": {
                "Payload": {
                    "type": "object",
                    "properties": {"name": {"example": "demo"}},
                    "required": ["name"],
                }
            }
        },
        "paths": {
            "/orders/{id}": {
                "parameters": [{"name": "id", "in": "path", "example": "a/b"}],
                **{
                    method: {
                        "parameters": [{"name": "q", "in": "query", "example": "hello world"}],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/Payload"}
                                }
                            }
                        },
                    }
                    for method in ["post", "put", "patch", "delete"]
                },
            }
        },
    }
    operations, skipped = compile_operations(spec)
    assert not skipped
    assert {op["method"] for op in operations} == {"POST", "PUT", "PATCH", "DELETE"}
    assert all(op["target"] == "/orders/a%2Fb?q=hello+world" for op in operations)
    assert all(op["body"] == '{"name": "demo"}' for op in operations)


def test_repeated_workflow_endpoint_preserves_per_step_input():
    spec = {
        "paths": {"/cart": {"post": {}}},
        "x-asoc-operation-sequence": [
            {"method": "POST", "path": "/cart", "request": {"body": '{"item":1}'}},
            {"method": "POST", "path": "/cart", "request": {"body": '{"item":2}'}},
        ],
    }
    operations, skipped = compile_operations(spec)
    assert not skipped
    assert [op["body"] for op in operations] == ['{"item":1}', '{"item":2}']


@pytest.mark.parametrize(
    "payload",
    [
        {"headers": {"Authorization": "secret"}},
        {"headers": {"Host": "outside"}},
        {"headers": {"X-Test": "value\r\nHost: outside"}},
        {"body": "x" * 65537},
    ],
)
def test_input_never_overrides_origin_or_credential(payload):
    ops, skipped = compile_operations({"paths": {"/": {"post": {"x-asoc-request": payload}}}})
    assert ops == []
    assert len(skipped) == 1


def test_encoded_and_templated_exclusions():
    from services.dast.operations import excluded_path

    assert excluded_path(["/logout"], "/%6cogout/")
    assert excluded_path(["/api/charge"], "/safe/../api/charge")
    assert excluded_path(["/users/{id}"], "/users/12")
    assert not excluded_path(["/logout"], "/other")

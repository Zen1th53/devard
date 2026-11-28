"""Compile approved OpenAPI inputs into bounded concrete HTTP operations."""

import json
import posixpath
import re
from urllib.parse import quote, unquote, urlencode

SUPPORTED = {"get", "post", "put", "patch", "delete", "head", "options"}


def resolve(value, spec, depth=0):
    if depth > 20:
        raise ValueError("reference_depth")
    if not isinstance(value, dict):
        raise ValueError("invalid_schema")
    reference = value.get("$ref")
    if reference:
        if not isinstance(reference, str) or not reference.startswith("#/"):
            raise ValueError("external_reference")
        node = spec
        for part in reference[2:].split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return resolve(node, spec, depth + 1)
    return value


def sample(schema, spec, depth=0):
    schema = resolve(schema, spec, depth)
    if depth > 20:
        raise ValueError("schema_depth")
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]
    if schema.get("allOf"):
        merged = {}
        for part in schema["allOf"]:
            value = sample(part, spec, depth + 1)
            if not isinstance(value, dict):
                raise ValueError("unsupported_allof")
            merged.update(value)
        return merged
    for variant in ["oneOf", "anyOf"]:
        if schema.get(variant):
            return sample(schema[variant][0], spec, depth + 1)
    kind = schema.get("type", "object" if "properties" in schema else "string")
    if isinstance(kind, list):
        kind = next((value for value in kind if value != "null"), "null")
    if kind == "null":
        return None
    if kind == "object":
        return {
            key: sample(value, spec, depth + 1)
            for key, value in schema.get("properties", {}).items()
            if key in schema.get("required", schema.get("properties", {}))
        }
    if kind == "array":
        count = max(1, schema.get("minItems", 1))
        if type(count) is not int or count > 10:
            raise ValueError("array_example_required")
        return [sample(schema.get("items", {}), spec, depth + 1) for _ in range(count)]
    if kind in {"integer", "number"}:
        return schema.get("minimum", min(1, schema.get("maximum", 1)))
    if kind == "boolean":
        return True
    return "asoc-example"


def compile_operations(spec):
    if "x-asoc-workflow" in spec:
        try:
            from workflow import compile_workflow
        except ImportError:
            from services.dast.workflow import compile_workflow
        return compile_workflow(spec), []
    operations = []
    skipped = []
    exclusions = spec.get("x-asoc-excluded-paths", [])
    for route, item in spec.get("paths", {}).items():
        for method in sorted(item.keys() & SUPPORTED):
            try:
                if excluded_path(exclusions, route):
                    raise ValueError("excluded_path")
                operation = resolve(item[method], spec)
                path = route
                query = {}
                headers = {}
                body = None
                parameters = [*item.get("parameters", []), *operation.get("parameters", [])]
                for raw in parameters:
                    parameter = resolve(raw, spec)
                    name = parameter["name"]
                    value = (
                        parameter["example"]
                        if "example" in parameter
                        else sample(parameter.get("schema", {}), spec)
                    )
                    if parameter["in"] == "path":
                        path = path.replace("{" + name + "}", quote(str(value), safe=""))
                    elif parameter["in"] == "query":
                        query[name] = value
                    elif parameter["in"] == "header":
                        if name.lower() not in {
                            "authorization",
                            "cookie",
                            "host",
                            "proxy-authorization",
                            "connection",
                            "content-length",
                        }:
                            headers[name] = str(value)
                    elif parameter["in"] == "cookie":
                        raise ValueError("cookie_requires_auth_profile")
                if (
                    "{" in path
                    or not path.startswith("/")
                    or path.startswith("//")
                    or any(c in path for c in ["\\", "\r", "\n", "\x00"])
                ):
                    raise ValueError("unresolved_path")
                request = operation.get("x-asoc-request")
                if request:
                    if set(request) - {"query", "headers", "body"}:
                        raise ValueError("unsupported_request_fields")
                    query.update(request.get("query", {}))
                    headers.update(request.get("headers", {}))
                    body = request.get("body")
                elif operation.get("requestBody"):
                    content = resolve(operation["requestBody"], spec).get("content", {})
                    content_type = next(
                        (
                            key
                            for key in [
                                "application/json",
                                "application/x-www-form-urlencoded",
                                "text/plain",
                                "application/xml",
                            ]
                            if key in content
                        ),
                        None,
                    )
                    if not content_type:
                        raise ValueError("unsupported_content_type")
                    definition = content[content_type]
                    value = (
                        definition["example"]
                        if "example" in definition
                        else sample(definition.get("schema", {}), spec)
                    )
                    body = (
                        json.dumps(value)
                        if content_type == "application/json"
                        else urlencode(value, doseq=True)
                        if content_type == "application/x-www-form-urlencoded"
                        else str(value)
                    )
                    headers["Content-Type"] = content_type
                if len(headers) > 50 or any(
                    not isinstance(k, str)
                    or not isinstance(v, str)
                    or len(k) > 100
                    or len(v) > 8192
                    or any(c in k + v for c in "\r\n\x00")
                    or k.lower()
                    in {
                        "authorization",
                        "cookie",
                        "host",
                        "proxy-authorization",
                        "connection",
                        "content-length",
                    }
                    for k, v in headers.items()
                ):
                    raise ValueError("invalid_headers")
                if body is not None and (not isinstance(body, str) or len(body.encode()) > 65536):
                    raise ValueError("request_body_limit")
                if excluded_path(exclusions, path):
                    raise ValueError("excluded_path")
                target = path + ("?" + urlencode(query, doseq=True) if query else "")
                if len(target) > 8192 or len(operations) >= 100:
                    raise ValueError("operation_limit")
                operations.append(
                    {
                        "method": method.upper(),
                        "path": path,
                        "target": target,
                        "headers": headers,
                        "body": body,
                    }
                )
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                skipped.append(
                    {
                        "method": method.upper(),
                        "path": route,
                        "reason": str(exc)
                        if re.fullmatch(r"[a-z_]{1,80}", str(exc))
                        else "invalid_operation",
                    }
                )
    sequence = spec.get("x-asoc-operation-sequence", [])
    if sequence:
        by_key = {(op["method"], op["path"]): op for op in operations}
        ordered = []
        for step in sequence:
            key = (
                (step.get("method", "").upper(), step.get("path"))
                if isinstance(step, dict)
                else None
            )
            if key not in by_key:
                skipped.append({"method": "", "path": "", "reason": "invalid_scenario_step"})
            else:
                if "request" in step:
                    request = step["request"]
                    compiled, rejected = compile_operations(
                        {
                            "paths": {
                                step["path"]: {step["method"].lower(): {"x-asoc-request": request}}
                            },
                            "x-asoc-excluded-paths": exclusions,
                        }
                    )
                    if rejected:
                        skipped.extend(rejected)
                    else:
                        ordered.extend(compiled)
                else:
                    ordered.append(by_key[key])
        operations = ordered
    return operations, skipped


def allowed_endpoint(spec, method, path):
    if path in spec.get("x-asoc-excluded-paths", []):
        return False
    for route, item in spec.get("paths", {}).items():
        if method.lower() not in item:
            continue
        expression = "^" + re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(route)) + "$"
        if re.fullmatch(expression, path):
            return True
    return False


def excluded_path(exclusions, path):
    """Compare decoded normalized paths so encoding/dot segments cannot bypass exclusions."""

    def canonical(value):
        for _ in range(4):
            decoded = unquote(value)
            if decoded == value:
                break
            value = decoded
        return posixpath.normpath("/" + value.replace("\\", "/").lstrip("/")).rstrip("/") or "/"

    candidate = canonical(path)
    for route in exclusions:
        expression = "^" + re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(canonical(route))) + "$"
        if re.fullmatch(expression, candidate):
            return True
    return False

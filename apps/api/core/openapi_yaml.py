"""Read bounded YAML using JSON scalar semantics and no reference expansion."""

import json
import math

import yaml
from rest_framework.serializers import ValidationError
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


class SpecLoader(yaml.BaseLoader):
    def __init__(self, stream):
        super().__init__(stream)
        self.depth = 0
        self.nodes = 0

    def compose_node(self, parent, index):
        self.depth += 1
        self.nodes += 1
        event = self.peek_event()
        if (
            self.depth > 32
            or self.nodes > 25000
            or isinstance(event, AliasEvent)
            or event.anchor is not None
            or event.tag is not None
        ):
            raise ValueError("YAML aliases, tags or document limits")
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1


def json_value(node):
    if isinstance(node, MappingNode):
        result = {}
        for key, value in node.value:
            if not isinstance(key, ScalarNode) or key.value in result or key.value == "<<":
                raise ValueError("Duplicate or unsupported mapping key")
            result[key.value] = json_value(value)
        return result
    if isinstance(node, SequenceNode):
        return [json_value(item) for item in node.value]
    if node.style is None and (
        node.value in {"true", "false", "null"} or node.value[:1] in "-0123456789"
    ):
        try:
            value = json.loads(node.value)
        except json.JSONDecodeError:
            return node.value
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("Non-finite number")
        return value
    return node.value


def parse_openapi_yaml(text):
    try:
        if not isinstance(text, str) or len(text.encode()) > 512 * 1024:
            raise ValueError("Oversized YAML")
        node = yaml.compose(text, Loader=SpecLoader)
        if not isinstance(node, MappingNode) or not node.value:
            raise ValueError("Document must contain an OpenAPI mapping")
        return json_value(node)
    except (ValueError, yaml.YAMLError):
        raise ValidationError(
            "Invalid OpenAPI YAML, duplicate keys, unsupported references or limits exceeded"
        ) from None

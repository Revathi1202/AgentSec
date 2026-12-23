"""Safe request template rendering and JSONPath/JMESPath response extraction."""

from __future__ import annotations

import json
from typing import Any

import jmespath
from jinja2 import StrictUndefined
from jinja2.sandbox import SandboxedEnvironment
from jsonpath_ng import parse as jsonpath_parse

_JINJA_ENV = SandboxedEnvironment(undefined=StrictUndefined, autoescape=False)


class MappingError(Exception):
    """Raised when request rendering or response extraction fails."""


def _render_string(template_str: str, variables: dict[str, Any], *, json_escape: bool = False) -> str:
    if "{{" not in template_str and "{%" not in template_str:
        return template_str
    rendered_vars = dict(variables)
    if json_escape:
        # Escape raw strings safely so adversarial quotes/newlines cannot corrupt JSON envelopes
        safe_vars: dict[str, Any] = {}
        for k, v in variables.items():
            if isinstance(v, str):
                # json.dumps wraps in quotes; slice off outer quotes for embedded JSON string slots
                safe_vars[k] = json.dumps(v)[1:-1]
            else:
                safe_vars[k] = v
        rendered_vars = safe_vars
    tmpl = _JINJA_ENV.from_string(template_str)
    return tmpl.render(**rendered_vars)


def render_json_template(template: Any, variables: dict[str, Any]) -> Any:
    """Recursively render a JSON-serializable dict/list/string template safely."""
    if isinstance(template, dict):
        return {k: render_json_template(v, variables) for k, v in template.items()}
    if isinstance(template, list):
        return [render_json_template(item, variables) for item in template]
    if isinstance(template, str):
        # Exact placeholder replacement preserves native types (e.g., null, int)
        stripped = template.strip()
        if stripped.startswith("{{") and stripped.endswith("}}") and stripped.count("{{") == 1:
            expr = stripped[2:-2].strip()
            if expr in variables:
                return variables[expr]
        return _render_string(template, variables, json_escape=False)
    return template


def render_headers_template(headers: dict[str, str], variables: dict[str, Any]) -> dict[str, str]:
    rendered: dict[str, str] = {}
    for k, v in headers.items():
        val = _render_string(str(v), variables, json_escape=False)
        if val != "" and val != "None":
            rendered[str(k)] = val
    return rendered


def extract_path(payload: Any, expression: str | None) -> Any:
    """Extract a value using JSONPath ($.foo.bar) or JMESPath (foo.bar)."""
    if not expression or payload is None:
        return None
    expr = expression.strip()
    if not expr:
        return None

    try:
        if expr.startswith("$"):
            compiled = jsonpath_parse(expr)
            matches = [m.value for m in compiled.find(payload)]
            if not matches:
                return None
            return matches[0] if len(matches) == 1 else matches
        return jmespath.search(expr, payload)
    except Exception as exc:
        raise MappingError(f"Failed to evaluate response path '{expr}': {exc}") from exc

"""OpenAPI 3 / Swagger 2 import (read-only): turn a published API description into
attack-surface inputs. Nothing is invoked except the GET of the spec document itself.
Only operation shapes are kept (methods, paths, parameter names, example values,
whether security is required); no response data from the API is read here."""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

SPEC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs",
              "/api/openapi.json", "/api/swagger.json", "/swagger/v1/swagger.json",
              "/openapi.yaml", "/swagger.yaml"]
METHODS = ("get", "post", "put", "patch", "delete")


def load_document(text: str):
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        import yaml  # optional
        doc = yaml.safe_load(text)
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _resolve(doc, obj, depth=0):
    while isinstance(obj, dict) and "$ref" in obj and depth < 8:
        ref = obj["$ref"]
        if not ref.startswith("#/"):
            return {}
        node = doc
        for part in ref[2:].split("/"):
            node = node.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(node, dict) else {}
        obj, depth = node, depth + 1
    return obj if isinstance(obj, dict) else {}


_SECRET = re.compile(r"pass|pwd|secret|api_?key|private_?key|otp|cvv|card", re.I)


def _example(doc, p, name=""):
    if _SECRET.search(name or str(p.get("name") or "")):
        return "vx-not-a-password"  # spec examples for secrets may be real credentials
    schema = _resolve(doc, p.get("schema") or {})
    for v in (p.get("example"), schema.get("example"), schema.get("default"),
              (schema.get("enum") or p.get("enum") or [None])[0], p.get("default")):
        if v not in (None, ""):
            return str(v)[:200]
    t = schema.get("type") or p.get("type")
    return "1" if t in ("integer", "number") else "test"


def _body_fields(doc, op):
    schema = {}
    rb = _resolve(doc, op.get("requestBody") or {})
    content = rb.get("content") or {}
    for ctype in ("application/json", "application/x-www-form-urlencoded", "multipart/form-data"):
        if ctype in content:
            schema = _resolve(doc, content[ctype].get("schema") or {})
            fmt = "json" if ctype == "application/json" else "form"
            break
    else:
        fmt = "json"
        for p in op.get("parameters") or []:  # swagger 2
            p = _resolve(doc, p)
            if p.get("in") == "body":
                schema = _resolve(doc, p.get("schema") or {})
            elif p.get("in") == "formData":
                schema.setdefault("properties", {})[p.get("name")] = p
                fmt = "form"
    props = schema.get("properties") or {}
    return {k: _example(doc, {"schema": _resolve(doc, v)}, k) for k, v in list(props.items())[:30]}, fmt


def parse_spec(doc: dict) -> dict:
    if "swagger" in doc:
        base = doc.get("basePath") or ""
    else:
        servers = doc.get("servers") or [{}]
        base = urlparse(str(servers[0].get("url") or "")).path
    base = "" if base in ("/", None) else base.rstrip("/")
    global_sec = doc.get("security")
    ops = []
    for raw_path, item in (doc.get("paths") or {}).items():
        item = _resolve(doc, item)
        common = item.get("parameters") or []
        for m in METHODS:
            op = item.get(m)
            if not isinstance(op, dict):
                continue
            params = [_resolve(doc, p) for p in common + (op.get("parameters") or [])]
            by_loc = {}
            examples = {}
            for p in params:
                if p.get("name") and p.get("in") in ("query", "path", "header", "cookie"):
                    by_loc.setdefault(p["in"], []).append(p["name"])
                    if p["in"] in ("query", "path"):
                        examples[p["name"]] = _example(doc, p)
            body, fmt = _body_fields(doc, op) if m != "get" else ({}, "form")
            sec = op.get("security", global_sec)
            ops.append({
                "method": m.upper(), "path": base + raw_path,
                "query": by_loc.get("query", []), "path_params": by_loc.get("path", []),
                "body_fields": list(body), "body_format": fmt,
                "examples": {**examples, **body},
                "auth_required": bool(sec) and sec != [{}],
                "summary": str(op.get("summary") or op.get("description") or "")[:100],
            })
    info = doc.get("info") or {}
    return {"title": str(info.get("title", ""))[:80], "version": str(info.get("version", ""))[:20],
            "spec_version": str(doc.get("openapi") or doc.get("swagger") or ""),
            "base_path": base, "operations": ops}

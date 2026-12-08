"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from __future__ import annotations

import ipaddress

import json

import re

from urllib.parse import urlsplit

_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z", re.ASCII)

_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

_CSP_TOKEN = re.compile(r"[a-z][a-z0-9-]*\Z", re.ASCII)

def _json(text):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("JSON فيه مفاتيح مكررة.")
            result[key] = value
        return result
    try:
        result = json.loads(text, object_pairs_hook=distinct)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError("JSON غير صالح.") from None
    if not isinstance(result, dict):
        raise ValueError("المطلوب كائن JSON.")
    return result

def _parse(text):
    """Read a single response as saved text, or headers in a JSON envelope."""
    headers = {}
    context = {}

    def add(name, value):
        if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
            raise ValueError("اسم ترويسة HTTP غير صالح.")
        if not isinstance(value, str) or _CTRL.search(value):
            raise ValueError("قيمة ترويسة HTTP غير صالحة.")
        headers.setdefault(name.lower(), []).append(value.strip(" \t"))

    if text.lstrip().startswith(("{", "[")):
        obj = _json(text)
        raw = obj.get("headers", obj)
        if "headers" in obj:
            context = {key: val for key, val in obj.items() if key != "headers"}
        if not isinstance(raw, dict):
            raise ValueError("الحقل headers لازم يكون كائن JSON.")
        for name, values in raw.items():
            if not isinstance(values, list):
                values = [values]
            for value in values:
                add(name, value)
        return headers, context

    lines = text.lstrip("\r\n").split("\n")
    if lines and re.fullmatch(r"HTTP/\d+(?:\.\d+)?[ \t]+[1-5]\d\d(?:[ \t]+[^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError("كل سطر لازم يكون ترويسة بصيغة Name: value.")
        add(name, value)
    if not headers and not text.strip():
        raise ValueError("المدخل فارغ؛ استخدم {} لعينة بلا ترويسات.")
    return headers, context

def _add(out, severity, message, fix=None):
    finding = {"severity": severity, "message": message}
    if fix:
        finding["fix"] = fix
    out.append(finding)

def _result(title, out, **details):
    return {"summary": f"{title}: {len(out)} ملاحظة في العينة.", "findings": out, "details": details}

def _csp_policies(headers):
    for header in headers.get("content-security-policy", []):
        for policy in header.split(","):
            directives = {}
            repeated = False
            for piece in policy.split(";"):
                parts = piece.strip().split()
                if not parts:
                    continue
                key = parts[0].lower()
                if _CSP_TOKEN.fullmatch(key):
                    if key in directives:
                        repeated = True
                    directives.setdefault(key, parts[1:])
            if directives:
                yield directives, repeated

def _csp(headers, _):
    findings = []
    policies = list(_csp_policies(headers))
    if not policies:
        note = "توجد سياسة Report-Only، لكنها لا تفرض القيود." if any(headers.get("content-security-policy-report-only", [])) else "لا توجد سياسة CSP مفروضة وقابلة للقراءة في العينة."
        _add(findings, "medium", note, "استخدم CSP مفروضة بعد اختبار توافق التطبيق.")
        return _result("سياسة المحتوى", findings, enforced_policies=0)
    if len(policies) > 1:
        _add(findings, "info", "توجد سياسات متعددة. المتصفح يطبقها معاً؛ الملاحظات التالية تخص كل سياسة منفردة.")
    for i, (p, repeated) in enumerate(policies, 1):
        if repeated:
            _add(findings, "low", f"السياسة {i}: توجد توجيهات مكررة وقد يُتجاهل ما بعد الأول.")
        for name in ("script-src-elem", "script-src-attr"):
            values = p.get(name, p.get("script-src", p.get("default-src")))
            if values is None:
                _add(findings, "medium", f"السياسة {i}: لا توجد قاعدة فعّالة لـ{name}.")
                continue
            lowered = {value.lower() for value in values}
            has_nonce_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in lowered)
            if "http:" in lowered or "*" in lowered or "https:" in lowered:
                _add(findings, "low" if "'strict-dynamic'" in lowered and has_nonce_hash and name == "script-src-elem" else "medium",
                     f"السياسة {i}: توجد مصادر واسعة في قاعدة {name}.",
                     "ضيّق مصادر السكربت إلى ما يحتاجه التطبيق.")
            if "'unsafe-inline'" in lowered and not has_nonce_hash:
                _add(findings, "medium", f"السياسة {i}: قاعدة {name} تسمح للسكربت المضمّن من دون nonce/hash واضح.")
        script = {x.lower() for x in p.get("script-src", p.get("default-src", []))}
        if "'unsafe-eval'" in script:
            _add(findings, "medium", f"السياسة {i}: تسمح بتقييم نص كسكربت.")
        if "base-uri" not in p:
            _add(findings, "info", f"السياسة {i}: لم تحدد base-uri؛ لا يرث من default-src.")
    return _result("سياسة المحتوى", findings, enforced_policies=len(policies))

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 1_000_000:
        raise ValueError("أدخل عينة نصية لا تتجاوز مليون محرف.")
    return _csp(*_parse(text))

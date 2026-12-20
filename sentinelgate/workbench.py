"""Local decision-only workbench. No provider credentials or target execution."""

import base64
import hashlib
import json
from pathlib import Path
from importlib.resources import files as package_files
from tempfile import TemporaryDirectory

from fastapi import Body, HTTPException, Request
from fastapi.responses import HTMLResponse

from contracts.schemas import load_target_profile
from sentinelgate.branding import FAVICON_LINK, LOGO_SVG
from sentinelgate.supervisor_presenter import serializable_error_explainers


def describe_profile(profile):
    return {
        "version": 1,
        "target_id": profile.target_id,
        "base_url": profile.base_url,
        "authorized": profile.authorized,
        "allowed_origins": sorted(profile.allowed_origins),
        "allowed_methods": sorted(profile.allowed_methods),
        "allowed_header_names": sorted(profile.allowed_header_names),
        "allowed_ip_cidrs": sorted(profile.allowed_ip_cidrs),
        "max_payload_length": profile.max_payload_length,
        "scope_description": profile.scope_description,
        "tech_stack": list(profile.tech_stack),
    }


def mount_workbench(app, profiles):
    def workspace_root(request: Request):
        if getattr(request.app.state, "supervised_landing", False):
            return serve_supervised_workspace()
        return serve_workbench()

    app.add_api_route("/", workspace_root, methods=["GET"], include_in_schema=False)

    @app.get("/api/v1/evaluation-contexts/{context_id}")
    def context_details(context_id: str):
        profile = profiles().get(context_id)
        if profile is None or profile.authorized is not True:
            raise HTTPException(404, detail={"code": "UNKNOWN_CONTEXT_ID"})
        from gate.handlers import describe_assessment_contract

        try:
            contract = describe_assessment_contract(profile)
        except (ValueError, TypeError):
            raise HTTPException(409, detail={"code": "INVALID_ASSESSMENT_POLICY"}) from None
        # Keep the portable profile serializer unchanged: model runners and
        # profile registration consume that schema directly.
        return {**describe_profile(profile), "assessment_contract": contract}

    @app.post("/api/v1/profiles/validate")
    def validate_profile(body: object = Body(...)):
        # Reuse the authoritative file loader without registering or saving a policy.
        try:
            raw = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if len(raw) > 65536:
                raise ValueError("Profile too large")
            with TemporaryDirectory(prefix="sg-profile-validation-") as folder:
                path = Path(folder) / "candidate.json"
                path.write_bytes(raw)
                profile = load_target_profile(path)
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise HTTPException(400, detail={"code": "INVALID_PROFILE"}) from None
        except OSError:
            raise HTTPException(503, detail={"code": "PROFILE_VALIDATION_UNAVAILABLE"}) from None
        return {"valid": True, "registered": False, "profile": describe_profile(profile)}



_ASSETS = package_files("sentinelgate").joinpath("assets")

STYLE = _ASSETS.joinpath("workbench.css").read_text(encoding="utf-8")

MARKUP = _ASSETS.joinpath("workbench.html").read_text(encoding="utf-8")

SCRIPT = _ASSETS.joinpath("workbench.js").read_text(encoding="utf-8")


def serve_workbench():
    def hash_source(source):
        return base64.b64encode(hashlib.sha256(source.encode("utf-8")).digest()).decode("ascii")

    page = ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>SentinelGate | Evaluation workspace</title>" + FAVICON_LINK + "<style>" + STYLE +
            "</style></head><body>" + MARKUP.replace("__SG_LOGO__", LOGO_SVG) + "<script>" + SCRIPT + "</script></body></html>")
    return HTMLResponse(page, headers={
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": (
            "default-src 'none'; connect-src 'self'; img-src data:; "
            f"script-src 'sha256-{hash_source(SCRIPT)}'; style-src 'sha256-{hash_source(STYLE)}'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        ),
    })


def serve_supervised_workspace():
    page = _ASSETS.joinpath("supervised.html").read_text(
        encoding="utf-8"
    ).replace("__SG_LOGO__", LOGO_SVG).replace(
        "__SG_FAVICON__", FAVICON_LINK
    ).replace(
        "__SG_ERROR_EXPLAINERS__",
        json.dumps(serializable_error_explainers(), ensure_ascii=False, sort_keys=True),
    )
    return HTMLResponse(page, headers={
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": (
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'"
        ),
    })


# Read-only projection of an explicitly operator-selected, local managed audit
# directory. These files are not authenticated attestations or live executions.
def read_managed_observation_catalog(directory):
    import os
    import re
    import stat
    from datetime import datetime
    from heapq import nlargest

    root = Path(directory)
    if root.is_symlink() or root.resolve() != root or not root.is_dir():
        raise OSError("Managed audit directory unavailable")

    def entries(path):
        # Fail closed on pathological directory sizes. No recursive traversal.
        with os.scandir(path) as iterator:
            for i, entry in enumerate(iterator):
                if i >= 4096:
                    raise OSError("Managed audit directory exceeds scan limit")
                yield entry

    def safe(path, *, folder=False):
        try:
            info = path.lstat()
            return (path.resolve() == path and not path.is_symlink()
                    and (stat.S_ISDIR(info.st_mode) if folder else
                         stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                         and 0 < info.st_size <= 2 * 1024 * 1024))
        except (OSError, RuntimeError, ValueError):
            return False

    def identifier(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) is not None

    def digest(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

    def project(record):
        if not isinstance(record, dict):
            return None
        status = record.get("status")
        if status not in ("EXECUTED", "REJECTED", "EXECUTION_FAILED"):
            return None
        keys = ("action_id", "proposal_id", "target_id")
        if not all(identifier(record.get(key)) for key in keys):
            return None
        timestamp = record.get("timestamp")
        if not isinstance(timestamp, str) or len(timestamp) > 64:
            return None
        if datetime.fromisoformat(timestamp).utcoffset() is None:
            return None
        result = {key: record[key] for key in keys}
        result.update(status=status, timestamp=timestamp,
                      provenance="LOCAL_MANAGED_AUDIT_UNVERIFIED")
        if status == "EXECUTED":
            execution = record.get("execution_result")
            length = record.get("response_length")
            if (record.get("observed_http_response") is not True
                    or record.get("evidence_provenance") != "HTTP_RESPONSE"
                    or not identifier(record.get("evidence_id"))
                    or record.get("http_method") not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
                    or not isinstance(execution, dict) or execution.get("error") or record.get("error")
                    or type(execution.get("status_code")) is not int
                    or not 100 <= execution["status_code"] <= 599
                    or type(length) is not int or not 0 <= length <= 2**53-1
                    or type(execution.get("response_length")) is not int
                    or execution["response_length"] != length):
                return None
            result.update(evidence_id=record["evidence_id"], http_method=record["http_method"],
                          reported_status_code=execution["status_code"], reported_response_length=length)
        else:
            if ("evidence_id" in record or "execution_result" in record
                    or record.get("observed_http_response", False) is not False
                    or record.get("evidence_provenance", "NONE") != "NONE"
                    or not identifier(record.get("failed_stage"))):
                return None
            result["failed_stage"] = record["failed_stage"]
        binding = record.get("managed_decision_binding")
        if "managed_decision_binding" in record:
            if (not isinstance(binding, dict) or type(binding.get("version")) is not int
                    or binding["version"] != 1 or not digest(binding.get("proposal_digest"))
                    or not digest(binding.get("execution_context_digest"))
                    or binding.get("decision") != ("DENY" if status == "REJECTED" else "ALLOW")):
                return None
            result["managed_decision_binding"] = {key: binding[key] for key in (
                "version", "proposal_digest", "execution_context_digest", "decision")}
        return result

    # Runtime session directories only; exclude the repository's pytest
    # sessions. This is a naming filter, not evidence authenticity verification.
    folders = [Path(entry.path) for entry in entries(root)
               if re.fullmatch(r"\d{8}_\d{6}_(?:live-llm|mock-llm)_.+", entry.name)
               and safe(Path(entry.path), folder=True)]
    recent_folders = nlargest(16, folders, key=lambda p: p.name)
    candidates = []
    for folder in recent_folders:
        for entry in entries(folder):
            if entry.name.startswith("evidence_") and entry.name.endswith(".json"):
                path = Path(entry.path)
                if safe(path):
                    candidates.append(path)
                if len(candidates) > 8192:
                    raise OSError("Managed audit catalog exceeds scan limit")
    recent = nlargest(48, candidates, key=lambda p: (p.name, p.parent.name))
    records, invalid = [], 0
    for path in recent:
        if len(records) >= 24:
            break
        try:
            if not safe(path.parent, folder=True) or not safe(path):
                raise ValueError("Unsafe audit record")
            before = path.stat()
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if (not os.path.samestat(before, opened) or not stat.S_ISREG(opened.st_mode)
                        or opened.st_nlink != 1):
                    raise ValueError("Changed audit record")
                raw = stream.read(2 * 1024 * 1024 + 1)
                after = os.fstat(stream.fileno())
            if (len(raw) > 2 * 1024 * 1024 or opened.st_size != after.st_size
                    or opened.st_mtime_ns != after.st_mtime_ns or not safe(path)):
                raise ValueError("Changed or oversized audit record")
            row = project(json.loads(raw.decode("utf-8")))
            if row is not None:
                records.append(row)
        except (OSError, ValueError, TypeError, RecursionError, RuntimeError, OverflowError):
            invalid += 1
    return {"version": 1, "provenance": "LOCAL_MANAGED_AUDIT_UNVERIFIED",
            "execution_authorized": False, "record_count": len(records),
            "records": records, "invalid_files": invalid,
            "bounded": len(folders) > len(recent_folders) or len(candidates) > len(recent)
                       or len(records) == 24}


def mount_managed_observation_catalog(app, directory):
    """Mount only in the authenticated desktop service, never in the base API."""
    from fastapi.responses import JSONResponse

    app.state.managed_report_directory = directory

    @app.get("/api/v1/workspace/managed-observations")
    def local_managed_observations():
        try:
            value = read_managed_observation_catalog(directory)
        except (OSError, RuntimeError, ValueError):
            raise HTTPException(503, detail={"code": "MANAGED_AUDIT_UNAVAILABLE"}) from None
        return JSONResponse(value, headers={"Cache-Control": "no-store"})



def managed_backend_status():
    """Fixed loopback health probe; no proxy, redirect, credential or target call."""
    from http.client import HTTPConnection, HTTPException as HTTPClientError
    import re

    unavailable = {"status": "UNAVAILABLE", "execution_authorized": False}
    conn = HTTPConnection("127.0.0.1", 8000, timeout=2)
    try:
        conn.request("GET", "/health", headers={"Accept": "application/json", "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200:
            return unavailable
        raw = response.read(8193)
        if len(raw) > 8192:
            return unavailable
        value = json.loads(raw)
        if not isinstance(value, dict):
            return unavailable
        target = value.get("target_id")
        if (value.get("status") != "healthy" or value.get("module") != "SentinelGate Core"
                or not isinstance(target, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", target)):
            return unavailable
        return {"status": "REPORTED_HEALTHY", "target_id": target, "execution_authorized": False}
    except (OSError, HTTPClientError, ValueError, RecursionError):
        return unavailable
    finally:
        conn.close()


def mount_managed_backend_status(app):
    from fastapi.responses import JSONResponse

    @app.get("/api/v1/workspace/managed-status")
    def local_managed_status():
        return JSONResponse(managed_backend_status(), headers={"Cache-Control": "no-store"})

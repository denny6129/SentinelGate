"""Local decision-only workbench. No provider credentials or target execution."""

import base64
import hashlib
import json
from pathlib import Path
from importlib.resources import files as package_files
from tempfile import TemporaryDirectory

from fastapi import Body, HTTPException
from fastapi.responses import HTMLResponse

from contracts.schemas import load_target_profile
from sentinelgate.branding import FAVICON_LINK, LOGO_SVG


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
    app.add_api_route("/", serve_workbench, methods=["GET"], include_in_schema=False)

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

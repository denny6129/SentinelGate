"""Offline readers for selected export formats. No network, subprocess or evidence authority."""
import hashlib
import json
import re
from xml.etree import ElementTree

FORMATS = ("har", "zap", "semgrep", "nuclei", "burp", "nmap", "nikto", "generic", "sarif")
LIMIT = 512 * 1024


def _rows(value):
    if not isinstance(value, list) or len(value) > 256:
        raise ValueError("Invalid collection or too many rows")
    return value


def _http_label(entry):
    status = entry["response"]["status"]
    if type(status) is not int or not 0 <= status <= 599:
        raise ValueError("Invalid HAR status")
    return f"HTTP {status}"


def _xml_labels(kind, source):
    if kind == "nmap":
        source = source.replace("<!DOCTYPE nmaprun>", "", 1)
    if "<!" in source or source.count("<") > 16000:
        raise ValueError("XML declarations, entities and large trees are unsupported")
    root = ElementTree.fromstring(source)
    if kind == "burp" and root.tag == "issues":
        return [issue.findtext("name") for issue in root.findall("issue")]
    if kind == "nikto" and root.tag == "niktoscan":
        return [item.get("id") for item in root.findall(".//item")]
    if kind == "nmap" and root.tag == "nmaprun":
        return [f"{port.attrib['protocol']}/{port.attrib['portid']} {port.find('state').attrib['state']}"
                for port in root.findall("./host/ports/port")]
    raise ValueError("Unsupported XML root")


def import_export(kind, source):
    if kind not in FORMATS or not isinstance(source, str):
        raise ValueError("Unsupported export")
    try:
        raw = source.encode("utf-8")
        if not raw or len(raw) > LIMIT:
            raise ValueError("Invalid export size")
        if kind in ("nmap", "nikto", "burp"):
            labels = _xml_labels(kind, source)
        elif kind == "nuclei":
            labels = [json.loads(line)["template-id"] for line in source.splitlines() if line.strip()]
        else:
            obj = json.loads(source)
            if kind == "sarif":
                if obj["version"] != "2.1.0":
                    raise ValueError("Unsupported SARIF version")
                labels = []
                for run in _rows(obj["runs"]):
                    driver = run["tool"]["driver"]["name"]
                    if not isinstance(driver, str) or not driver.strip() or not driver.isprintable():
                        raise ValueError("Invalid SARIF driver name")
                    if "externalPropertyFileReferences" in run:
                        raise ValueError("External SARIF result sets are unsupported")
                    for result in _rows(run["results"]):
                        rule = result["ruleId"]
                        if not isinstance(rule, str) or not rule.strip():
                            raise ValueError("Expected a SARIF rule ID")
                        labels.append(driver + " / " + rule)
                        if len(labels) > 256:
                            raise ValueError("Too many results")
            elif kind == "har":
                labels = [_http_label(entry) for entry in _rows(obj["log"]["entries"])]
            elif kind == "zap":
                labels = [a["alert"] for site in _rows(obj["site"]) for a in _rows(site["alerts"])]
            elif kind == "semgrep":
                labels = [row["check_id"] for row in _rows(obj["results"])]
            else:
                if set(obj) != {"version", "findings"} or type(obj["version"]) is not int or obj["version"] != 1:
                    raise ValueError("Unknown schema")
                labels = [row["title"] for row in _rows(obj["findings"])]
        result = {"format": kind, "sha256": hashlib.sha256(raw).hexdigest(),
                  "classification": "UNVERIFIED_TOOL_OUTPUT", "labels": labels}
        validate_record(result)
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, ElementTree.ParseError) as exc:
        raise ValueError("Invalid or unsupported tool export") from exc


def validate_record(record):
    if (type(record) is not dict or set(record) - {"proposal_digest"} != {"format", "sha256", "classification", "labels"}
            or record["format"] not in FORMATS or record["classification"] != "UNVERIFIED_TOOL_OUTPUT"
            or not isinstance(record["sha256"], str) or not re.fullmatch("[a-f0-9]{64}", record["sha256"])):
        raise ValueError("Invalid tool record")
    if "proposal_digest" in record and (not isinstance(record["proposal_digest"], str) or not re.fullmatch("[a-f0-9]{64}", record["proposal_digest"])):
        raise ValueError("Invalid decision binding")
    for label in _rows(record["labels"]):
        if not isinstance(label, str) or not 1 <= len(label) <= 180 or not label.isprintable():
            raise ValueError("Invalid tool record label")

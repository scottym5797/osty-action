#!/usr/bin/env python3
"""Turn an `osty xray --format json` report into a CI result.

Exit codes: 0 pass, 1 findings matched fail-on, 2 usage error,
3 incomplete scan (no vulnerability data, no lockfile, or an unreadable lockfile).
A scan that checked nothing must never pass.
"""
import argparse
import json
import os
import re
import sys

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
FAIL_ON_CHOICES = {"kev", "critical", "high", "any", "none"}


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--report", required=True)
    p.add_argument("--fail-on", default="kev,critical")
    p.add_argument("--baseline", default="")
    p.add_argument("--write-baseline", default="")
    p.add_argument("--sarif", default="")
    p.add_argument("--summary", default="")
    p.add_argument("--outputs", default="")
    return p.parse_args()


def fail_on_set(raw):
    items = {s.strip().lower() for s in raw.split(",") if s.strip()}
    bad = items - FAIL_ON_CHOICES
    if not items or bad:
        print(f"::error title=osty-action::fail-on must be a comma-separated list of {', '.join(sorted(FAIL_ON_CHOICES))}, got \"{raw}\"", file=sys.stderr)
        sys.exit(2)
    return items


def version_key(v):
    parts = re.split(r"[.+-]", str(v or "").lstrip("v"))
    return [(0, int(x)) if x.isdigit() else (-1, x) for x in parts]


def finding_key(f):
    return f"{f.get('advisory_key', '')}|{f.get('purl_base', '')}|{f.get('version', '')}"


def package_name(purl_base):
    name = purl_base.split("/", 1)[-1] if "/" in purl_base else purl_base
    return name.replace("%40", "@")


MAX_ROWS = 15


def incomplete_reason(report):
    packages = ((report.get("summary") or {}).get("packages") or {}).get("packages") or 0
    if packages == 0:
        return "No supported lockfile was found, so nothing was checked. Commit a lockfile such as package-lock.json, pnpm-lock.yaml, uv.lock, go.sum or Cargo.lock."
    feed = (report.get("inputs") or {}).get("advisory_feed") or {}
    if not feed.get("advisories") or feed.get("source") == "UNAVAILABLE":
        return "No vulnerability data was loaded, so this is not a clean result. Check network access to feeds.osty.dev or provide a cached feed."
    for repo in report.get("repositories") or []:
        for lock in repo.get("lockfiles") or []:
            serious = [i for i in lock.get("issues") or [] if not is_package_note(i)]
            if serious:
                msg = f"{lock.get('path')} could not be read fully, so results are incomplete: {serious[0]}"
                if any("parent" in str(i) and "not available" in str(i) for i in serious):
                    msg = msg.rstrip(".") + "." + (" Maven parent POMs and BOMs are not downloaded. Run `mvn -q dependency:go-offline` first"
                            " and set dependency-cache: maven=~/.m2/repository.")
                return msg
    return ""


def is_package_note(issue):
    """One package osty could not check (for example a git source). The rest of the lockfile was checked."""
    return str(issue).rstrip(".").endswith("cannot be verified")


def package_notes(report):
    return [str(i) for repo in report.get("repositories") or [] for lock in repo.get("lockfiles") or []
            for i in lock.get("issues") or [] if is_package_note(i)]


def matches(f, rules):
    if "any" in rules:
        return True
    sev = str(f.get("severity", "")).upper()
    return ("kev" in rules and f.get("is_kev")) or ("critical" in rules and sev == "CRITICAL") or (
        "high" in rules and sev in ("CRITICAL", "HIGH"))


def build_groups(findings):
    groups = {}
    for f in findings:
        g = groups.setdefault((f["purl_base"], f["version"]), {"purl_base": f["purl_base"], "version": f["version"], "findings": []})
        g["findings"].append(f)
    out = []
    for g in groups.values():
        fs = g["findings"]
        fixed = [f.get("fixed_version") for f in fs if f.get("fixed_version")]
        g["target"] = max(fixed, key=version_key) if fixed else ""
        g["kev"] = sum(1 for f in fs if f.get("is_kev"))
        g["critical"] = sum(1 for f in fs if str(f.get("severity")).upper() == "CRITICAL")
        g["high"] = sum(1 for f in fs if str(f.get("severity")).upper() == "HIGH")
        g["new"] = sum(1 for f in fs if f.get("_new"))
        g["matched"] = sum(1 for f in fs if f.get("_matched"))
        g["epss"] = max((f.get("epss_score") or 0) for f in fs)
        g["locations"] = sorted({loc for f in fs for loc in (f.get("locations") or [])})
        out.append(g)
    out.sort(key=lambda g: (not g["target"], -g["kev"], -g["critical"], -(g["critical"] + g["high"]), -g["epss"], g["purl_base"]))
    return out


def counts_text(g):
    parts = []
    if g["kev"]:
        parts.append(f"{g['kev']} known exploited")
    if g["critical"]:
        parts.append(f"{g['critical']} critical")
    if g["high"]:
        parts.append(f"{g['high']} high")
    other = len(g["findings"]) - g["critical"] - g["high"]
    if other:
        parts.append(f"{other} lower")
    return ", ".join(parts)


def manifest_location(repo_root, name, lockfiles):
    manifest = os.path.join(repo_root, "package.json")
    if os.path.isfile(manifest):
        with open(manifest, encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                col = line.find(f'"{name}"')
                if col >= 0:
                    return "package.json", i, col + 1
    return (lockfiles[0] if lockfiles else "package-lock.json"), 1, 1


def write_sarif(path, groups, repo_root):
    rules, results = [], []
    for g in groups:
        name = package_name(g["purl_base"])
        worst = max((SEVERITY_RANK.get(str(f.get("severity")).upper(), 0) for f in g["findings"]), default=0)
        level = "error" if g["kev"] or worst >= 4 else "warning" if worst == 3 else "note"
        rule_id = f"osty/{name}@{g['version']}"
        ids = sorted({f.get("advisory_key", "") for f in g["findings"]})
        rules.append({
            "id": rule_id,
            "name": "VulnerableDependency",
            "shortDescription": {"text": f"{name} {g['version']} has known vulnerabilities"},
            "help": {"text": "Advisories: " + ", ".join(ids)},
            "properties": {"security-severity": {4: "9.5", 3: "7.5", 2: "5.0", 1: "2.0"}.get(worst, "0.0"), "tags": ["security", "dependency"]},
        })
        file, line, col = manifest_location(repo_root, name, g["locations"])
        prefix = os.path.relpath(repo_root, os.environ.get("GITHUB_WORKSPACE") or repo_root)
        if prefix != "." and not prefix.startswith(".."):
            file = f"{prefix}/{file}"
        target = f" → {g['target']}" if g["target"] else " (no fixed version yet)"
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"Upgrade {name} {g['version']}{target}: {len(g['findings'])} advisories ({counts_text(g)})."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line, "startColumn": col}}}],
            "partialFingerprints": {"ostyGroup": f"{g['purl_base']}@{g['version']}"},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Osty X-Ray", "informationUri": "https://osty.dev", "rules": rules}}, "results": results}],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)


def main():
    args = parse_args()
    rules = fail_on_set(args.fail_on)
    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)
    lines, outputs = [], {}

    reason = incomplete_reason(report)
    if reason:
        lines += ["### Osty X-Ray: incomplete", "", reason, ""]
        outputs.update({"result": "incomplete", "exit-code": "3"})
        finish(args, lines, outputs)
        print(f"::error title=osty-action::{reason}", file=sys.stderr)
        return 3

    actionable = [f for f in report.get("findings") or [] if f.get("classification") == "ACTIONABLE"]
    baseline = set()
    if args.baseline:
        if not os.path.isfile(args.baseline):
            print(f"::error title=osty-action::baseline {args.baseline} does not exist; create it with write-baseline", file=sys.stderr)
            return 2
        with open(args.baseline, encoding="utf-8") as fh:
            baseline = set(json.load(fh).get("findings") or [])
    for f in actionable:
        f["_new"] = finding_key(f) not in baseline
        f["_matched"] = f["_new"] and "none" not in rules and matches(f, rules)

    groups = build_groups(actionable)
    matched = sum(1 for f in actionable if f["_matched"])
    new = sum(1 for f in actionable if f["_new"])
    packages = report["summary"]["packages"]["packages"]

    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as fh:
            json.dump({"tool": "osty-xray", "findings": sorted(finding_key(f) for f in actionable)}, fh, indent=2)
            fh.write("\n")
    if args.sarif:
        write_sarif(args.sarif, groups, os.getcwd())

    status = "failed" if matched else "passed"
    head = f"{len(actionable)} advisories in {len(groups)} of {packages} packages → {len(groups)} upgrades"
    if baseline:
        head += f" · {new} new since baseline"
    lines += [f"### Osty X-Ray: {status}", "", head, ""]
    if groups:
        lines += ["| # | Upgrade | Advisories | New |", "| ---: | --- | --- | ---: |"]
        for i, g in enumerate(groups[:MAX_ROWS], 1):
            target = g["target"] or "no fix yet"
            lines.append(f"| {i} | **{package_name(g['purl_base'])}** {g['version']} → {target} | {counts_text(g)} | {g['new']} |")
        lines.append("")
        if len(groups) > MAX_ROWS:
            lines += [f"…and {len(groups) - MAX_ROWS} more upgrades, ranked lower. The full list is in the report (report-path output){' and the Security tab' if args.sarif else ''}.", ""]
    notes = package_notes(report)
    if notes:
        lines += [f"Not checked ({len(notes)}): " + "; ".join(notes[:5]) + (" …" if len(notes) > 5 else ""), ""]
        for n in notes[:10]:
            print(f"::warning title=osty-action::{n}", file=sys.stderr)
    rule_text = "never fails" if "none" in rules else f"fails on: {', '.join(sorted(rules))}"
    lines.append(f"{matched} finding(s) matched ({rule_text}{', new only' if baseline else ''}).")
    outputs.update({"result": status, "exit-code": "1" if matched else "0", "actionable": str(len(actionable)),
                    "new": str(new), "matched": str(matched), "upgrades": str(len(groups))})
    if args.sarif:
        outputs["sarif-path"] = os.path.abspath(args.sarif)
    finish(args, lines, outputs)
    print(f"osty-action: xray {status}: {head}; {matched} matched fail-on", file=sys.stderr)
    return 1 if matched else 0


def finish(args, lines, outputs):
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    if args.outputs:
        with open(args.outputs, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")


if __name__ == "__main__":
    sys.exit(main())

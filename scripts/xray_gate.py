#!/usr/bin/env python3
"""Turn an `osty xray --format json` report into a CI result.

Exit codes: 0 pass, 1 findings matched fail-on, 2 usage error,
3 incomplete scan (no vulnerability data, no lockfile, or an unreadable lockfile).
A scan that checked nothing must never pass.

Grace: findings that were already there when the baseline started get a deadline
(grace kev=14d,critical=30d by default). New findings matching fail-on fail now.
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.parse

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
FAIL_ON_CHOICES = {"kev", "critical", "high", "any", "none"}


def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--report", default="")
    p.add_argument("--site", default="", help="site.json from site_scan.py: report as a website check")
    p.add_argument("--fail-on", default="kev,critical")
    p.add_argument("--grace", default="kev=14d,critical=30d")
    p.add_argument("--baseline", default="", help="baseline file to read, created if missing (see --create-baseline)")
    p.add_argument("--create-baseline", default="true", help="create a missing baseline (false on pull requests)")
    p.add_argument("--sarif", default="")
    p.add_argument("--summary", default="")
    p.add_argument("--outputs", default="")
    p.add_argument("--print", action="store_true", help="also print the summary to the terminal as plain text")
    return p.parse_args()


def fail_on_set(raw):
    items = {s.strip().lower() for s in raw.split(",") if s.strip()}
    bad = items - FAIL_ON_CHOICES
    if not items or bad:
        print(f"::error title=osty-action::fail-on must be a comma-separated list of {', '.join(sorted(FAIL_ON_CHOICES))}, got \"{raw}\"", file=sys.stderr)
        sys.exit(2)
    return items


GRACE_RULES = {"kev", "critical", "high", "any"}
FOREVER = None


def parse_grace(raw, rules):
    """'kev=14d,critical=30d', '0', 'forever' or '30d' -> {rule: timedelta or FOREVER}. Unlisted rules get 0."""
    out = {}
    for tok in [t.strip().lower() for t in raw.split(",") if t.strip()]:
        rule, _, dur = tok.rpartition("=")
        m = re.fullmatch(r"(\d+)d|0|forever", dur)
        if not m or (rule and rule not in GRACE_RULES):
            print(f"::error title=osty-action::grace must look like kev=14d,critical=30d, 0 or forever, got \"{raw}\"", file=sys.stderr)
            sys.exit(2)
        value = FOREVER if dur == "forever" else dt.timedelta(days=int(m.group(1) or 0))
        for r in ([rule] if rule else sorted(GRACE_RULES)):
            out[r] = value
    return {r: out.get(r, dt.timedelta(0)) for r in GRACE_RULES}


def matched_rules(f, rules):
    sev = str(f.get("severity", "")).upper()
    hit = []
    if "any" in rules:
        hit.append("any")
    if "kev" in rules and f.get("is_kev"):
        hit.append("kev")
    if "critical" in rules and sev == "CRITICAL":
        hit.append("critical")
    if "high" in rules and sev in ("CRITICAL", "HIGH"):
        hit.append("high")
    return hit


def now_utc():
    forced = os.environ.get("OSTY_NOW")  # tests only
    return dt.datetime.fromisoformat(forced.replace("Z", "+00:00")) if forced else dt.datetime.now(dt.timezone.utc)


def day(d):
    return f"{d.day} {d.strftime('%b %Y')}"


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
        dues = [f["_due"] for f in fs if f.get("_due")]
        g["due"] = min(dues) if dues else None
        g["overdue"] = any(f.get("_overdue") for f in fs)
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
            "message": {"text": f"Upgrade {name} {g['version']}{target}: {len(g['findings'])} advisories ({counts_text(g)})."
                        + (f" Fails this check from {day(g['due'])}." if g.get("due") and not g["matched"] else "")},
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
    lines, outputs = [], {}
    site = None
    if args.site:
        with open(args.site, encoding="utf-8") as fh:
            site = json.load(fh)
        outputs["libraries"] = str(len(site.get("detections") or []))
        if not site.get("detections"):
            lines += ["### Osty site check: nothing recognized", "",
                      f"Checked {len(site.get('fetched') or [])} scripts on {site.get('final_url') or site.get('url')}. "
                      "No known library versions were visible. That doesn't mean the site is safe: most modern builds strip version information.", ""]
            lines += site_notes(site)
            outputs.update({"result": "passed", "exit-code": "0", "matched": "0", "due": "0", "upgrades": "0"})
            finish(args, lines, outputs)
            print("osty-action: site check found no recognizable libraries", file=sys.stderr)
            return 0
    if not args.report:
        print("::error title=osty-action::--report is required", file=sys.stderr)
        return 2
    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)
    title = "Osty site check" if site else "Osty X-Ray"

    reason = incomplete_reason(report)
    if reason:
        lines += [f"### {title}: incomplete", "", reason, ""]
        outputs.update({"result": "incomplete", "exit-code": "3"})
        finish(args, lines, outputs)
        print(f"::error title=osty-action::{reason}", file=sys.stderr)
        return 3

    actionable = [f for f in report.get("findings") or [] if f.get("classification") == "ACTIONABLE"]
    grace = parse_grace(args.grace, rules)
    now = now_utc()
    created, known, started, notes_top = None, set(), False, []
    if args.baseline:
        if os.path.isfile(args.baseline):
            with open(args.baseline, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict) or not data.get("created"):
                print(f"::error title=osty-action::{args.baseline} has no created date. Delete it to start a new baseline.", file=sys.stderr)
                return 2
            created = dt.datetime.fromisoformat(str(data["created"]).replace("Z", "+00:00"))
            known = set(data.get("findings") or [])
        else:
            created, known, started = now, {finding_key(f) for f in actionable}, True
            if args.create_baseline == "true":
                os.makedirs(os.path.dirname(os.path.abspath(args.baseline)), exist_ok=True)
                with open(args.baseline, "w", encoding="utf-8") as fh:
                    json.dump({"tool": "osty-xray", "version": 2, "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                               "findings": sorted(known)}, fh, indent=2)
                    fh.write("\n")
                outputs["baseline-created"] = "true"
                notes_top.append(f"Started a baseline today: findings already here get until their deadline ({grace_text(grace, rules)}). New ones fail now.")
            else:
                notes_top.append("No baseline yet (one is started by a push or scheduled run), so today counts as its start.")

    global NO_BASELINE
    NO_BASELINE = created is None
    for f in actionable:
        key = finding_key(f)
        f["_new"] = created is None or key not in known
        hit = [] if "none" in rules else matched_rules(f, rules)
        f["_matched"] = False
        if not hit:
            continue
        if f["_new"]:
            f["_matched"] = True
            continue
        waits = [grace[r] for r in hit]
        wait = FOREVER if all(w is FOREVER for w in waits) else min(w for w in waits if w is not FOREVER)
        if wait is FOREVER:
            continue
        due = created + wait
        if now >= due:
            f["_matched"] = f["_overdue"] = True
        else:
            f["_due"] = due

    groups = build_groups(actionable)
    matched = sum(1 for f in actionable if f["_matched"])
    new = sum(1 for f in actionable if f["_new"])
    due_groups = [g for g in groups if g["due"] and not g["matched"]]
    packages = report["summary"]["packages"]["packages"]

    if args.sarif and site:
        print("::warning title=osty-action::sarif is not written in site mode: code scanning needs a file in the repository", file=sys.stderr)
    elif args.sarif:
        write_sarif(args.sarif, groups, os.getcwd())

    status = "failed" if matched else "passed"
    where = f" seen on {site.get('final_url') or site.get('url')}" if site else ""
    noun = "libraries" if site else "packages"
    if not actionable:
        head = f"No known vulnerabilities in the {packages} {noun}{where}."
        notes_top = [n for n in notes_top if not n.startswith("Started a baseline")]
    else:
        head = (f"{plural(len(actionable), 'advisory', 'advisories')} in {len(groups)} of {packages} {noun}{where}"
                f" → {plural(len(groups), 'upgrade')}")
    if created and not started:
        head += f" · baseline from {day(created)}, {new} new since"
    lines += [f"### {title}: {status}", "", head, ""] + [n + "\n" for n in notes_top]
    if due_groups:
        nxt = min(g["due"] for g in due_groups)
        lines += [f"**{plural(len(due_groups), 'upgrade')} {'has' if len(due_groups) == 1 else 'have'} a deadline.** The first fails this check on {day(nxt)}.", ""]
    if groups:
        lines += ["| # | Upgrade | Advisories | Status |", "| ---: | --- | --- | --- |"]
        for i, g in enumerate(groups[:MAX_ROWS], 1):
            target = g["target"] or "no fix yet"
            lines.append(f"| {i} | **{package_name(g['purl_base'])}** {g['version']} → {target} | {counts_text(g)} | {status_text(g, now)} |")
        lines.append("")
        if len(groups) > MAX_ROWS:
            lines += [f"…and {len(groups) - MAX_ROWS} more upgrades, ranked lower. The full list is in the report (report-path output){' and the Security tab' if args.sarif else ''}.", ""]
    if site:
        if any(g["purl_base"] == "pkg:npm/next" for g in groups):
            lines += ["Next.js advisories mostly affect the server. A check from outside can't see whether your host already blocks them, so read these as \"upgrade\", not \"you are being attacked\".", ""]
        lines += ["| Library | Version | Seen in |", "| --- | --- | --- |"]
        for d in site["detections"]:
            lines.append(f"| {d['name']} | {d['version']} | `{short_url(d['where'])}` |")
        lines += [""] + site_notes(site)
    notes = package_notes(report)
    if notes:
        lines += [f"Not checked ({len(notes)}): " + "; ".join(notes[:5]) + (" …" if len(notes) > 5 else ""), ""]
        for n in notes[:10]:
            print(f"::warning title=osty-action::{n}", file=sys.stderr)
    for g in due_groups[:5]:
        print(f"::warning title=osty-action::{package_name(g['purl_base'])} {g['version']} → {g['target'] or 'no fix yet'} ({counts_text(g)}) fails this check from {day(g['due'])}", file=sys.stderr)
    rule_text = "never fails" if "none" in rules else f"fails on: {', '.join(sorted(rules))}; grace for findings already there: {grace_text(grace, rules)}" if created else f"fails on: {', '.join(sorted(rules))}"
    lines.append(f"{plural(matched, 'finding')} {'fails' if matched == 1 else 'fail'} this check ({rule_text}).")
    outputs.update({"result": status, "exit-code": "1" if matched else "0", "actionable": str(len(actionable)),
                    "new": str(new), "matched": str(matched), "upgrades": str(len(groups)), "due": str(len(due_groups)),
                    "next-due": min(g["due"] for g in due_groups).strftime("%Y-%m-%d") if due_groups else ""})
    if args.sarif:
        outputs["sarif-path"] = os.path.abspath(args.sarif)
    finish(args, lines, outputs)
    print(f"osty-action: {'site check' if site else 'xray'} {status}: {head}; {matched} matched fail-on", file=sys.stderr)
    return 1 if matched else 0


NO_BASELINE = False


def plural(n, one, many=None):
    return f"{n} {one if n == 1 else (many or one + 's')}"


def short_url(url, limit=70):
    """Shorten a script address without losing where it came from: keep the scheme, host and file name."""
    url = url.split("?")[0].split("#")[0]
    if len(url) <= limit:
        return url
    parts = urllib.parse.urlsplit(url)
    if not parts.netloc:
        return "…" + url[-(limit - 1):]
    return f"{parts.scheme}://{parts.netloc}/…/{parts.path.rsplit('/', 1)[-1]}"


def site_notes(site):
    out = [f"Checked {len(site.get('fetched') or [])} scripts on the same site or known CDNs"
           + (f", skipped {site['skipped']} on other sites" if site.get("skipped") else "")
           + (f", left {site['unfetched']} unread at the limit" if site.get("unfetched") else "")
           + ". Libraries whose builds hide their version can't be seen from outside.", ""]
    for n in site.get("notes") or []:
        out += [n + ".", ""]
    return out


def grace_text(grace, rules):
    shown = [r for r in ("kev", "critical", "high", "any") if r in rules]
    def one(w):
        return "forever" if w is FOREVER else "none" if not w else f"{w.days} days"
    return ", ".join(f"{'known exploited' if r == 'kev' else r} {one(grace[r])}" for r in shown) or "none"


def status_text(g, now):
    if g["matched"]:
        if g["overdue"]:
            return "**fails now** (past its deadline)"
        return "**fails now**" if NO_BASELINE else "**fails now** (new)"
    if g["due"]:
        days = (g["due"] - now).days
        return f"fails from {day(g['due'])} ({days} days)" if days >= 1 else f"fails from {day(g['due'])} (today)"
    return "—"


def render_text(lines, color):
    """Markdown summary -> aligned plain text for a terminal."""
    def style(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text

    def clean(text):
        text = text.replace("`", "")
        if color:
            text = re.sub(r"\*\*fails now\*\*", style("fails now", "31;1"), text)
            text = re.sub(r"fails from ([^|]+?\))", lambda m: style("fails from " + m.group(1), "33"), text)
            text = re.sub(r"\*\*(.+?)\*\*", lambda m: style(m.group(1), "1"), text)
        return text.replace("**", "")

    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-+:?", c) for c in cells):
                    rows.append([clean(c) for c in cells])
                i += 1
            plain = [[re.sub(r"\033\[[0-9;]*m", "", c) for c in r] for r in rows]
            widths = [max(len(r[k]) for r in plain if k < len(r)) for k in range(max(len(r) for r in rows))]
            for n, (r, p) in enumerate(zip(rows, plain)):
                cells = [c + " " * (widths[k] - len(p[k])) for k, c in enumerate(r)]
                text = "  ".join(cells).rstrip()
                out.append(style(text, "2") if n == 0 else text)
            continue
        if line.startswith("### "):
            out.append(style(line[4:], "1"))
        else:
            out.append(clean(line))
        i += 1
    return "\n".join(out).rstrip() + "\n"


def finish(args, lines, outputs):
    if getattr(args, "print", False):
        sys.stdout.write(render_text(lines, sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    if args.outputs:
        with open(args.outputs, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")


if __name__ == "__main__":
    sys.exit(main())

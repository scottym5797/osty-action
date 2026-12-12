#!/usr/bin/env python3
"""Passively check a public website for known JavaScript libraries and their versions.

It downloads what a browser would: the page, the scripts it loads, and the modules
those scripts import, on the same site or a well-known CDN. It never submits forms,
guesses paths or sends anything but plain GET requests.

Writes, in --out:
  site.json          what was fetched and what was detected (with the script it was found in)
  package.json       the detected libraries, as npm dependencies
  package-lock.json  the same, so `osty xray` can look them up

Exit codes: 0 done (even if nothing was recognized), 3 the page could not be fetched.
"""
import argparse
import concurrent.futures
import gzip
import heapq
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "osty-site-check/0.2 (+https://osty.dev)"
MAX_FILE_BYTES = 6 * 1024 * 1024
MAX_TOTAL_BYTES = 40 * 1024 * 1024
TIMEOUT = 20
PARALLEL = 6  # scripts fetched at once, the same per-site limit browsers use
CDN_HOSTS = {
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "code.jquery.com", "ajax.googleapis.com",
    "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "cdn.skypack.dev", "esm.sh", "ga.jspm.io",
}
V = r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"

# Versions read from a script's address, without downloading it.
URL_SIGNATURES = [
    (re.compile(r"cdnjs\.cloudflare\.com/ajax/libs/([^/]+)/" + V + r"/"), None),
    (re.compile(r"(?:cdn\.jsdelivr\.net/npm|unpkg\.com|esm\.sh|ga\.jspm\.io/npm:)/?((?:@[^/@]+/)?[^/@]+)@" + V), None),
    (re.compile(r"code\.jquery\.com/jquery-" + r"(\d+\.\d+\.\d+)" + r"(?:\.slim)?(?:\.min)?\.js"), "jquery"),
    (re.compile(r"code\.jquery\.com/ui/" + V + r"/"), "jquery-ui"),
    (re.compile(r"ajax\.googleapis\.com/ajax/libs/([^/]+)/" + V + r"/"), None),
    (re.compile(r"bootstrapcdn\.com/(?:twitter-)?bootstrap/" + V + r"/"), "bootstrap"),
    (re.compile(r"/jquery[-.](\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js"), "jquery"),
]
CDN_NAMES = {
    "lodash.js": "lodash", "moment.js": "moment", "twitter-bootstrap": "bootstrap", "angular.js": "angular",
    "angularjs": "angular", "jqueryui": "jquery-ui", "handlebars.js": "handlebars", "underscore.js": "underscore",
    "vue.js": "vue", "backbone.js": "backbone", "knockout": "knockout", "Chart.js": "chart.js", "d3": "d3",
}

# Versions read from a script's contents: license banners and version constants that survive minifying.
Q = "[\"'`]"
CONTENT_SIGNATURES = [
    ("jquery", [r"/\*!\s*jQuery v" + V, r"jQuery JavaScript Library v" + V]),
    ("jquery-ui", [r"jQuery UI - v" + V]),
    ("bootstrap", [r"Bootstrap v" + V + r" \(https?://getbootstrap"]),
    ("lodash", [r"(?s)lodash\.com.{0,4000}?VERSION\s*=\s*" + Q + V, Q + r"(4\.\d+\.\d+)" + Q + r",[\w$]+=200\b"]),
    ("underscore", [r"Underscore\.js " + V]),
    ("moment", [r"//! moment\.js\s*\n?//! version : " + V]),
    ("angular", [r"AngularJS v" + V]),
    ("@angular/core", [r"ng-version" + Q + r",\s*" + Q + V]),
    ("vue", [r"Vue\.js v" + V]),
    ("react-dom", [r"version:" + Q + V + Q + r",rendererPackageName:" + Q + "react-dom",
                   r"useHostTransitionStatus\(\)\},[\w$]+\.version=" + Q + V + Q,
                   r"@license React v" + V + r"\s*\*?\s*react-dom\."]),
    ("react", [r"@license React v" + V + r"\s*\*?\s*react\.production",
               r"useTransition\(\)\},[\w$]+\.version=" + Q + V + Q]),
    ("next", [r"window\.next\s*=\s*\{\s*version:\s*" + Q + V + Q]),
    ("handlebars", [r"@license handlebars v" + V, r"Handlebars v" + V]),
    ("dompurify", [r"@license DOMPurify " + V, r"DOMPurify " + V + r" \|"]),
    ("axios", [r"Axios v" + V + r" Copyright"]),
    ("core-js", [r"version:" + Q + V + Q + r",mode:" + Q + r"(?:global|pure)" + Q]),
    ("backbone", [r"Backbone\.js " + V]),
    ("knockout", [r"Knockout JavaScript library v" + V]),
    ("swiper", [r"Swiper " + V]),
    ("chart.js", [r"Chart\.js v" + V]),
]
CONTENT_SIGNATURES = [(name, [re.compile(p) for p in pats]) for name, pats in CONTENT_SIGNATURES]

SCRIPT_TAG = re.compile(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.I)
PRELOAD_TAG = re.compile(r"<link\b[^>]*\brel\s*=\s*[\"'](?:modulepreload|preload)[\"'][^>]*>", re.I)
HREF = re.compile(r"\bhref\s*=\s*[\"']([^\"']+)[\"']", re.I)
JS_REF = re.compile(r"[\"'`]((?:\.{1,2}/|/|assets/|static/chunks/)[^\"'`\s<>]{1,300}?\.m?js)(?:\?[^\"'`\s]*)?[\"'`]")
LIBRARY_FILE = re.compile(r"(react|react-dom|vue|jquery|lodash|moment|angular|vendors?|framework|polyfills?)[-.~_]", re.I)
HINT = re.compile(r"react|vue|angular|jquery|lodash|moment|vendor|framework|polyfill|bootstrap|axios|main|index|app|runtime|chunk|lib|core", re.I)
VERSION_HEADER = re.compile(r"\d+\.\d+")


class LimitedRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 3


def fetch(url, limit=MAX_FILE_BYTES):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip", "Accept": "*/*"})
    opener = urllib.request.build_opener(LimitedRedirects)
    with opener.open(req, timeout=TIMEOUT) as resp:
        body = resp.read(limit + 1)
        if resp.headers.get("Content-Encoding", "").lower() == "gzip":
            body = gzip.decompress(body)
        return resp.geturl(), resp.status, dict(resp.headers.items()), body[:limit]


def site_key(host):
    parts = (host or "").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def allowed(url, page_host):
    host = urllib.parse.urlsplit(url).hostname or ""
    return urllib.parse.urlsplit(url).scheme in ("http", "https") and (
        site_key(host) == site_key(page_host) or host in CDN_HOSTS)


def resolve(ref, base, origin):
    if ref.startswith("assets/"):
        return urllib.parse.urljoin(origin + "/", ref)
    if ref.startswith("static/chunks/"):
        return urllib.parse.urljoin(origin + "/_next/", ref)
    return urllib.parse.urljoin(base, ref)


def detect_url(url, found):
    for rx, fixed in URL_SIGNATURES:
        m = rx.search(url)
        if m:
            if fixed:
                name, version = fixed, m.group(1)
            else:
                name, version = CDN_NAMES.get(m.group(1), m.group(1)), m.group(2)
            add(found, name, version, url, "address")
            return


NEXT_CLIENT = re.compile(r"=" + Q + V + Q + r",[\w$]+=\(0,[\w$]+\.default\)\(\)[^;]{0,40};class [\w$]+ extends [\w$.]+Component\{componentDidCatch")
NEXT_VAR = re.compile(r"window\.next\s*=\s*\{\s*version:\s*([A-Za-z_$][\w$]*)")


def detect_content(text, url, found):
    m = NEXT_VAR.search(text)
    if m:  # turbopack builds: window.next={version:r} with r="16.2.10" set earlier in the same file
        defs = list(re.finditer(r"(?<![\w$.])" + re.escape(m.group(1)) + r"\s*=\s*" + Q + V + Q, text[:m.start()]))
        if defs:
            add(found, "next", defs[-1].group(1), url, "contents")
        else:  # pages router: next/dist/client sets `version` beside the error boundary class
            pm = NEXT_CLIENT.search(text)
            if pm:
                add(found, "next", pm.group(1), url, "contents")
    for name, pats in CONTENT_SIGNATURES:
        for rx in pats:
            m = rx.search(text)
            if m:
                add(found, name, m.group(1), url, "contents")
                break


def add(found, name, version, url, how):
    key = (name, version)
    if key not in found:
        found[key] = {"name": name, "version": version, "where": url, "how": how}


def scan(url, max_scripts, parallel=PARALLEL):
    report = {"url": url, "fetched": [], "skipped": 0, "errors": [], "notes": [], "detections": []}
    try:
        final, status, headers, body = fetch(url)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        report["error"] = f"Could not fetch {url}: {getattr(exc, 'reason', exc)}"
        return report
    report.update({"final_url": final, "status": status})
    if status >= 400:
        report["error"] = f"{url} answered HTTP {status}"
        return report
    split = urllib.parse.urlsplit(final)
    origin, page_host = f"{split.scheme}://{split.netloc}", split.hostname
    for h in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = next((val for k, val in headers.items() if k.lower() == h.lower()), "")
        if v and VERSION_HEADER.search(v):
            report["notes"].append(f"The {h} header shows a version: {v}")
    html = body.decode("utf-8", "replace")
    found = {}
    m = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", html, re.I)
    if m and VERSION_HEADER.search(m.group(1)):
        report["notes"].append(f"The page says it was built with {m.group(1)}")
    detect_content(html, final, found)
    queue, seen, order = [], set(), [0]

    def push(ref, base, rank):
        u = resolve(ref, base, origin).split("#")[0]
        if u in seen:
            return
        seen.add(u)
        detect_url(u, found)
        if not allowed(u, page_host):
            report["skipped"] += 1
            return
        name = os.path.basename(urllib.parse.urlsplit(u).path)
        if LIBRARY_FILE.match(name):
            rank = 0
        elif rank > 1 and HINT.search(name):
            rank = 2
        order[0] += 1
        heapq.heappush(queue, (rank, order[0], u))

    for ref in SCRIPT_TAG.findall(html):
        push(ref, final, 1)
    for tag in PRELOAD_TAG.findall(html):
        h = HREF.search(tag)
        if h and re.search(r"\.m?js(\?|$)", h.group(1)):
            push(h.group(1), final, 1)
    for ref in JS_REF.findall(html):
        push(ref, final, 3)

    # Worker threads only download. Detection and the queue stay on this thread, so the
    # scripts found and the libraries detected do not depend on which download finishes first.
    total, attempts, running = 0, 0, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
        while True:
            while (queue and len(running) < parallel and total < MAX_TOTAL_BYTES
                   and len(report["fetched"]) + len(running) < max_scripts):
                u = heapq.heappop(queue)[2]
                running[pool.submit(fetch, u)] = (attempts, u)
                attempts += 1
            if not running:
                break
            done, _ = concurrent.futures.wait(running, return_when=concurrent.futures.FIRST_COMPLETED)
            for fut in sorted(done, key=lambda f: running[f][0]):
                _, u = running.pop(fut)
                try:
                    _, st, _, js = fut.result()
                except (urllib.error.URLError, OSError, ValueError) as exc:
                    report["errors"].append(f"{u}: {getattr(exc, 'reason', exc)}")
                    continue
                if st >= 400:
                    report["errors"].append(f"{u}: HTTP {st}")
                    continue
                total += len(js)
                report["fetched"].append(u)
                text = js.decode("utf-8", "replace")
                detect_content(text, u, found)
                for ref in dict.fromkeys(JS_REF.findall(text)):
                    push(ref, u, 3)
    report["unfetched"] = len(queue)

    dets = list(found.values())
    if any(d["name"] == "next" for d in dets):
        bundled = [d for d in dets if d["name"] in ("react", "react-dom") and "canary" in d["version"]]
        if bundled:
            report["notes"].append("Next.js ships its own React build; it is covered by the Next.js version.")
        dets = [d for d in dets if d not in bundled]
    report["detections"] = sorted(dets, key=lambda d: d["name"])
    return report


def write_lockfile(out, detections):
    deps = {}
    for d in detections:  # one version per package: npm lockfiles hold one top-level copy
        deps.setdefault(d["name"], d["version"])
    pkg = {"name": "osty-site-check", "private": True, "dependencies": deps}
    lock = {"name": "osty-site-check", "lockfileVersion": 3, "requires": True,
            "packages": {"": {"name": "osty-site-check", "dependencies": deps}}}
    for name, version in deps.items():
        lock["packages"][f"node_modules/{name}"] = {
            "version": version, "resolved": f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"}
    with open(os.path.join(out, "package.json"), "w", encoding="utf-8") as fh:
        json.dump(pkg, fh, indent=2)
    with open(os.path.join(out, "package-lock.json"), "w", encoding="utf-8") as fh:
        json.dump(lock, fh, indent=2)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--max-scripts", type=int, default=80)
    p.add_argument("--parallel", type=int, default=PARALLEL, help="scripts to fetch at once (1 fetches one at a time)")
    a = p.parse_args()
    if not re.match(r"https?://", a.url):
        print(f"::error title=osty-action::url must start with https:// or http://, got \"{a.url}\"", file=sys.stderr)
        return 2
    os.makedirs(a.out, exist_ok=True)
    report = scan(a.url, a.max_scripts, max(1, a.parallel))
    with open(os.path.join(a.out, "site.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    if report.get("error"):
        print(f"::error title=osty-action::{report['error']}", file=sys.stderr)
        return 3
    write_lockfile(a.out, report["detections"])
    names = ", ".join(f"{d['name']} {d['version']}" for d in report["detections"]) or "none recognized"
    print(f"osty-action: checked {len(report['fetched'])} scripts on {report['final_url']}; libraries: {names}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

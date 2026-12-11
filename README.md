# osty-action

Osty (osty.dev) is a pre-install supply-chain firewall, runtime lineage, upgrade intelligence, and policy-governed fleet remediation platform for cloud-native software fleets.

`osty-dev/osty-action` runs the Apache 2.0 `osty` CLI in GitHub Actions.
It validates `.osty/policy.yaml` with `osty policy validate`, gates your lockfile with `osty verify` against Ed25519-signed verdicts, and can sign an Ed25519 provenance attestation for your build with `osty stamp`.
Results land in step outputs and in a Markdown table on the job summary.

## Why use osty-action in GitHub Actions

- **Fail builds on malicious packages before install**: Blocks compromised npm (`package-lock.json`), Python (`uv.lock`, `requirements.txt`) and Go (`go.sum`, `go.mod`) dependencies before `npm ci`, `uv sync` or `go build` runs untrusted install scripts.
- **Zero SaaS tokens or write permissions**: Runs with `permissions: contents: read`, verifies Ed25519-signed verdicts locally from SQLite or an imported `osty airgap export` archive, and makes no outbound API calls during verification.
- **Fail-closed supply-chain security**: Unknown or unverified packages are quarantined and fail the job by default (`fail-on-block: "true"`), unlike advisory-only scanners that allow newly published malware through.
- **Drop-in alternative to Socket and Snyk CI gates**: Pairs Firecracker behavioral detonation verdicts with keyless Sigstore verification of the `osty` binary itself.

| Check | `osty-dev/osty-action` | Static CI scanners (Trivy, Snyk) | SaaS PR apps (Socket) |
| --- | --- | --- | --- |
| Blocks malicious `postinstall` / `setup.py` packages pre-install | Yes (detonation + signed verdicts) | No (known CVEs only) | Heuristic alerts on PRs |
| Runs offline on self-hosted or air-gapped runners | Yes (`osty-bin` + `airgap-archive`) | Partial (CVE DB only) | No |
| Requires GitHub write permissions or SaaS API token | No (`contents: read` only) | Usually requires API token | Requires GitHub App install |
| Built-in Ed25519 provenance attestation | Yes (`stamp-artifact-digest`) | No | No |

## Check dependencies for vulnerabilities that matter

```yaml
name: osty
on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * *"
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  xray:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: osty
        uses: osty-dev/osty-action@v2
        with:
          fail-on: kev,critical            # or high, any, none
          grace: kev=14d,critical=30d      # the default
          sarif: osty.sarif
      - if: always() && steps.osty.outputs.sarif-path != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: osty.sarif
```

- **New findings** that match `fail-on` fail the step now (exit 1), and the job summary lists the upgrades that fix them.
- **Findings already there when you install it** get a deadline instead of a red build: 14 days for known-exploited, 30 for critical. The summary counts down ("fails from 25 Dec 2026"), and the step fails once a deadline passes. Nothing is ignored for good unless you choose that.
- **Grace is configurable** per rule: `grace: 0` fails everything now, `grace: kev=0,critical=30d` fails known-exploited now, and `grace: forever` only fails on new findings. Rules you don't list get 0.
- **The baseline is kept for you** in GitHub's Actions cache (`baseline: auto`). A push or scheduled run starts it and pull requests read it. The daily schedule keeps the cache from expiring. If it's ever lost, the summary says a new baseline started that day. To review it in git instead, set `baseline: .osty/baseline.json` and commit the file the first run creates. `baseline: none` turns grace off.
- The step also fails (exit 3) if Osty loaded no vulnerability data or found no lockfile, so a scan that checked nothing never passes.
- Code analysis runs when Docker is available (it is on GitHub-hosted Linux runners). Set `reachability: off` to skip it.
- Supports npm, pnpm, yarn, bun, uv, poetry, Pipfile, requirements.txt, Go, Cargo, Bundler, Composer, Maven and Gradle lockfiles. For Maven, run `mvn -q dependency:go-offline` first and set `dependency-cache: maven=~/.m2/repository` so parent POMs and BOMs resolve.
- A package osty can't check (for example one installed from git) is listed under "Not checked" and doesn't stop the scan.

## Watch a live website

```yaml
name: osty-site
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  site:
    runs-on: ubuntu-latest
    steps:
      - uses: osty-dev/osty-action@v2
        with:
          mode: site
          url: https://example.com
```

- Osty fetches the page and the scripts it loads, like a browser would: same site and well-known CDNs only, plain GET requests, nothing else. Only check sites you own or may test.
- It reads library versions from script addresses and contents (jQuery, React, Next.js, Angular, Vue, lodash, Bootstrap and more), then ranks them with the same `fail-on`, `grace` and baseline as `mode: xray`.
- The summary lists every library it saw and the script it saw it in. Builds that strip versions hide libraries from any outside check, so "nothing recognized" is never reported as safe.
- It reports incomplete (exit 3) if the page can't be fetched.

## Gate a lockfile on every pull request

```yaml
name: osty
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: osty
        uses: osty-dev/osty-action@v1
        with:
          mode: verify
          lockfile: package-lock.json
          cache: .osty/edge-cache.sqlite
```

`osty verify` reads verdicts only from a local SQLite edge cache.
To fill one in the job, pass a signed archive from `osty airgap export`.
The action runs `osty airgap import`, which checks every bundle signature, the chain and downgrades before it writes, and then gates the lockfile against the imported verdicts:

```yaml
      - id: osty
        uses: osty-dev/osty-action@v1
        with:
          mode: verify
          lockfile: package-lock.json
          airgap-archive: osty-intel.tar.gz
          airgap-brain-public-key: .osty/brain.pub.pem
```

With no cache, or no verdict for a package, `osty verify` fails closed: the package is quarantined and the step fails.

## Record the verdict without failing the build

```yaml
      - id: osty
        uses: osty-dev/osty-action@v1
        with:
          mode: verify
          lockfile: package-lock.json
          cache: .osty/edge-cache.sqlite
          fail-on-block: "false"
      - if: steps.osty.outputs.blocked != '0'
        env:
          BLOCKED: ${{ steps.osty.outputs.blocked }}
        run: echo "osty blocked $BLOCKED dependencies"
```

## Sign provenance for a built artifact

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - run: make dist/app.tgz
      - id: digest
        run: echo "sha256=sha256:$(sha256sum dist/app.tgz | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
      - name: Write the signing key
        env:
          OSTY_STAMP_KEY: ${{ secrets.OSTY_STAMP_KEY }}
        run: |
          umask 077
          printf '%s\n' "$OSTY_STAMP_KEY" > "$RUNNER_TEMP/stamp.pem"
      - id: osty
        uses: osty-dev/osty-action@v1
        with:
          mode: verify
          lockfile: package-lock.json
          cache: .osty/edge-cache.sqlite
          stamp-artifact-digest: ${{ steps.digest.outputs.sha256 }}
          stamp-signing-key: ${{ runner.temp }}/stamp.pem
          stamp-public-key: .osty/stamp.pub.pem
      - uses: actions/upload-artifact@v4
        with:
          name: provenance
          path: ${{ steps.osty.outputs.attestation-path }}
```

Create the key pair once with `osty stamp keygen --private-key stamp.pem --public-key stamp.pub.pem`, store `stamp.pem` as the `OSTY_STAMP_KEY` secret and commit `stamp.pub.pem`.
`osty stamp` reads the repository, commit and run from the GitHub Actions environment and binds them into the signed statement.
When `stamp-public-key` is set, the action checks the new attestation with `osty stamp verify` before it sets `attestation-path`.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `0.1.0` | `osty` release to download from `github.com/osty-dev/osty`, as `0.1.0`, `v0.1.0` or `latest`. Ignored when `osty-bin` is set. |
| `osty-bin` | empty | Path to a preinstalled `osty` binary. Skips the download, for offline and self-hosted runners. |
| `policy` | empty | Path to `.osty/policy.yaml`. Empty validates `.osty/policy.yaml` when it exists, or `$OSTY_POLICY_PATH` when set. A path you set must exist. |
| `lockfile` | empty | Lockfile for `osty verify`. Empty picks the first of `package-lock.json`, `uv.lock`, `requirements.txt`, `go.sum` and `go.mod` in `working-directory`. |
| `cache` | empty | SQLite edge cache with signed verdicts, passed as `--cache`. Empty uses `$OSTY_EDGE_CACHE`, or a fresh cache in `$RUNNER_TEMP` when `airgap-archive` is set. |
| `airgap-archive` | empty | Signed `osty airgap export` archive to verify and import with `osty airgap import` before the gate runs. |
| `airgap-brain-public-key` | empty | Ed25519 brain public key PEM every bundle in `airgap-archive` must verify against. Required with `airgap-archive`. |
| `airgap-manifest-public-key` | empty | Ed25519 public key PEM that must have signed the archive manifest. |
| `origin` | `prod-ci` | `osty verify --origin`, `prod-ci` or `dev-laptop`, which selects the policy's `proxyFailureMode`. |
| `stamp-artifact-digest` | empty | `sha256:` digest of a built artifact. When set, the action runs `osty stamp`. |
| `stamp-signing-key` | empty | Ed25519 PKCS#8 private key PEM for `osty stamp`. Empty uses `$OSTY_SIGNING_KEY`. |
| `stamp-public-key` | empty | Ed25519 public key PEM. When set, the action runs `osty stamp verify` on the new attestation. |
| `stamp-out` | `provenance.json` | Attestation path, relative to `working-directory`. |
| `working-directory` | `.` | Directory the action runs in. Paths in other inputs are relative to it. |
| `fail-on-block` | `true` | `true` fails the step when `osty verify` quarantines or blocks a dependency. `false` records the outputs and passes. |
| `require-signature` | `false` | `true` fails the step unless `cosign` verifies the Sigstore signature on the release `checksums.txt`. `false` still checks it whenever `cosign` is on `PATH` and the release publishes one. Ignored when `osty-bin` is set. |

If no lockfile is found and `stamp-artifact-digest` is empty, the action fails with exit code 2.
If no lockfile is found and `stamp-artifact-digest` is set, it only signs provenance.

## Outputs

| Output | Description |
| --- | --- |
| `blocked` | Dependencies `osty verify` blocked. |
| `quarantined` | Dependencies `osty verify` quarantined. |
| `allowed` | Dependencies `osty verify` allowed. |
| `exit-code` | `osty verify` exit code: 0 passed, 1 held or blocked, 2 usage error. |
| `verdict-json` | The `osty verify --json` report as compact JSON. |
| `verdict-path` | Path of the `osty verify --json` report file. |
| `attestation-path` | Absolute path of the signed attestation, when `stamp-artifact-digest` is set. |

The `verdict-json` report has this shape:

```json
{
  "path": "package-lock.json",
  "format": "NPM_PACKAGE_LOCK",
  "total": 2,
  "allowed": 1,
  "quarantined": 0,
  "blocked": 1,
  "findings": [
    {
      "ecosystem": "NPM",
      "name": "evil-postinstall-fixture",
      "version": "1.2.3",
      "decision": "PULL_DECISION_BLOCK_MALICIOUS",
      "verdict": "SUPPLY_CHAIN_VERDICT_CONFIRMED_MALICIOUS",
      "reasons": ["signed verdict CONFIRMED_MALICIOUS (canary_exfil=false, git_match=MATCHED)"]
    }
  ]
}
```

## Security and permissions

- The action needs no token and no write permission, so `permissions: contents: read` is enough.
- Inputs reach `scripts/run.sh` only as environment variables and are never interpolated into shell source, so a crafted input cannot inject commands.
- Downloads come from `https://github.com/osty-dev/osty/releases/download/v<version>/`, and the archive's SHA-256 must match the release `checksums.txt` before the action extracts it.
- When `cosign` is on `PATH`, for example after `sigstore/cosign-installer`, the action runs `cosign verify-blob` on `checksums.txt` with the release `checksums.txt.sigstore.json` before it trusts any checksum.
- The signature must come from a workflow in `github.com/osty-dev/osty` running on the `v<version>` tag, issued by `https://token.actions.githubusercontent.com`, and `require-signature: true` fails closed when `cosign` or the bundle is missing.
- Pin the action to a full commit SHA, such as `osty-dev/osty-action@<sha>`, if your policy requires immutable references.
- `osty airgap import`, `osty verify` and `osty stamp` make no network calls; only the binary download does, and `osty-bin` removes it.
- Write signing keys to `$RUNNER_TEMP` with `umask 077`, as in the example above, and never commit them.

## Requirements

Linux or macOS runners on `amd64` or `arm64`, with `bash`, `curl`, `tar`, `sha256sum` or `shasum`, and `python3` or `jq`.
GitHub-hosted Ubuntu and macOS runners have all of them.

## Links

- CLI reference: <https://osty.dev/docs/cli>
- GitHub Actions guide: <https://osty.dev/integrations/github-actions>
- Policy reference: <https://osty.dev/docs/policy>

## License

Apache-2.0.
See [LICENSE](LICENSE).
The `osty` binary the action downloads is distributed under `Apache-2.0 AND LicenseRef-Osty-Source-Available`.

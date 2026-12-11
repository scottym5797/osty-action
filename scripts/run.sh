#!/usr/bin/env bash
set -euo pipefail

readonly release_base_url="${OSTY_RELEASE_BASE_URL:-https://github.com/osty-dev/osty/releases/download}"
readonly latest_release_url="${OSTY_LATEST_RELEASE_URL:-https://github.com/osty-dev/osty/releases/latest}"
state_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
readonly state_dir="${state_root%/}"
readonly lockfile_candidates=(package-lock.json uv.lock requirements.txt go.sum go.mod)

download_dir=""
osty=""
cache="${CACHE:-${OSTY_EDGE_CACHE:-}}"
verify_code=0

cleanup() {
	if [ -n "$download_dir" ]; then
		rm -rf "$download_dir"
	fi
}
trap cleanup EXIT

escape_command_value() {
	local value="$1"
	value="${value//'%'/'%25'}"
	value="${value//$'\r'/'%0D'}"
	value="${value//$'\n'/'%0A'}"
	printf '%s' "$value"
}

log() {
	printf 'osty-action: %s\n' "$*" >&2
}

die() {
	local code="$1"
	shift
	printf '::error title=osty-action::%s\n' "$(escape_command_value "$*")" >&2
	exit "$code"
}

set_output() {
	local name="$1" value="$2" delimiter
	if [ -z "${GITHUB_OUTPUT:-}" ]; then
		return 0
	fi
	delimiter="osty_$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
	printf '%s<<%s\n%s\n%s\n' "$name" "$delimiter" "$value" "$delimiter" >>"$GITHUB_OUTPUT"
}

summary() {
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		printf '%s\n' "$@" >>"$GITHUB_STEP_SUMMARY"
	fi
}

absolute_path() {
	case "$1" in
	/*) printf '%s' "$1" ;;
	*) printf '%s/%s' "$PWD" "$1" ;;
	esac
}

is_true() {
	case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
	true | 1 | yes) return 0 ;;
	false | 0 | no) return 1 ;;
	esac
	die 2 "fail-on-block must be true or false, got \"$1\""
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		die 1 "neither sha256sum nor shasum is available to verify the osty download"
	fi
}

detect_os() {
	case "$(uname -s)" in
	Linux) printf 'linux' ;;
	Darwin) printf 'darwin' ;;
	*) die 1 "unsupported runner OS $(uname -s); osty releases cover linux and darwin" ;;
	esac
}

detect_arch() {
	case "$(uname -m)" in
	x86_64 | amd64) printf 'amd64' ;;
	arm64 | aarch64) printf 'arm64' ;;
	*) die 1 "unsupported runner architecture $(uname -m); osty releases cover amd64 and arm64" ;;
	esac
}

resolve_version() {
	local requested="$1" effective
	if [ "$requested" = "latest" ]; then
		effective="$(curl -fsSLI --retry 3 -o /dev/null -w '%{url_effective}' "$latest_release_url")" || die 1 "could not resolve the latest osty release from $latest_release_url"
		requested="${effective##*/}"
	fi
	requested="${requested#v}"
	if ! printf '%s' "$requested" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$'; then
		die 2 "version must be latest or a release such as 0.1.0, got \"$1\""
	fi
	printf '%s' "$requested"
}

download_osty() {
	local version os arch archive expected actual
	version="$(resolve_version "${OSTY_VERSION:-latest}")"
	os="$(detect_os)"
	arch="$(detect_arch)"
	archive="osty_${version}_${os}_${arch}.tar.gz"
	log "downloading $archive from $release_base_url/v$version"
	curl -fsSL --retry 3 -o "$download_dir/$archive" "$release_base_url/v$version/$archive" || die 1 "could not download $release_base_url/v$version/$archive"
	curl -fsSL --retry 3 -o "$download_dir/checksums.txt" "$release_base_url/v$version/checksums.txt" || die 1 "could not download $release_base_url/v$version/checksums.txt"
	expected="$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$download_dir/checksums.txt")"
	if [ -z "$expected" ] || [ "$(printf '%s\n' "$expected" | wc -l | tr -d ' ')" != "1" ]; then
		die 1 "checksums.txt has no single entry for $archive"
	fi
	actual="$(sha256_of "$download_dir/$archive")"
	if [ "$actual" != "$expected" ]; then
		die 1 "sha256 mismatch for $archive: checksums.txt lists $expected, download is $actual"
	fi
	mkdir "$download_dir/extract"
	tar -xzf "$download_dir/$archive" -C "$download_dir/extract" osty || die 1 "$archive does not contain an osty binary"
	chmod 0755 "$download_dir/extract/osty"
	osty="$download_dir/extract/osty"
}

resolve_osty() {
	if [ -n "${OSTY_BIN:-}" ]; then
		[ -f "$OSTY_BIN" ] && [ -x "$OSTY_BIN" ] || die 1 "osty-bin $OSTY_BIN is not an executable file"
		osty="$(absolute_path "$OSTY_BIN")"
		return 0
	fi
	download_dir="$(mktemp -d "$state_dir/osty-action.XXXXXX")"
	download_osty
}

resolve_policy() {
	local requested="${POLICY:-${OSTY_POLICY_PATH:-}}"
	if [ -n "$requested" ]; then
		[ -f "$requested" ] || die 1 "policy $requested does not exist in $PWD"
		printf '%s' "$requested"
	elif [ -f .osty/policy.yaml ]; then
		printf '.osty/policy.yaml'
	fi
}

resolve_lockfile() {
	local candidate
	if [ -n "${LOCKFILE:-}" ]; then
		[ -f "$LOCKFILE" ] || die 1 "lockfile $LOCKFILE does not exist in $PWD"
		printf '%s' "$LOCKFILE"
		return 0
	fi
	for candidate in "${lockfile_candidates[@]}"; do
		if [ -f "$candidate" ]; then
			printf '%s' "$candidate"
			return 0
		fi
	done
}

read_report_python() {
	python3 - "$1" "$2" 2>/dev/null <<'PY'
import json
import sys

mode, path = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    report = json.load(handle)
if not isinstance(report, dict) or not isinstance(report.get("total"), int):
    sys.exit(1)


def cell(value):
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


if mode == "fields":
    for key in ("total", "allowed", "quarantined", "blocked"):
        print(f"{key}={int(report.get(key) or 0)}")
elif mode == "compact":
    print(json.dumps(report, separators=(",", ":"), sort_keys=True))
elif mode == "rows":
    for finding in report.get("findings") or []:
        reasons = "; ".join(finding.get("reasons") or [])
        print(f"| `{cell(finding.get('ecosystem', ''))}` | `{cell(finding.get('name', ''))}` | `{cell(finding.get('version', ''))}` | {cell(finding.get('decision', ''))} | {cell(finding.get('verdict', ''))} | {cell(reasons)} |")
PY
}

read_report_jq() {
	case "$1" in
	fields) jq -er 'select(.total | type == "number") | "total=\(.total)", "allowed=\(.allowed // 0)", "quarantined=\(.quarantined // 0)", "blocked=\(.blocked // 0)"' "$2" ;;
	compact) jq -ecS 'select(.total | type == "number")' "$2" ;;
	rows) jq -er 'def cell: tostring | gsub("\\\\"; "\\\\") | gsub("\\|"; "\\|") | gsub("[\r\n]"; " "); (.findings // [])[] | "| `\(.ecosystem | cell)` | `\(.name | cell)` | `\(.version | cell)` | \(.decision | cell) | \(.verdict | cell) | \((.reasons // []) | join("; ") | cell) |"' "$2" ;;
	esac
}

read_report() {
	if command -v python3 >/dev/null 2>&1; then
		read_report_python "$1" "$2"
	elif command -v jq >/dev/null 2>&1; then
		read_report_jq "$1" "$2"
	else
		die 1 "python3 or jq is required to read the osty verify report"
	fi
}

report_field() {
	printf '%s\n' "$1" | awk -F= -v key="$2" '$1 == key { print $2 }'
}

validate_policy() {
	local policy="$1"
	if [ -z "$policy" ]; then
		log "no policy file; osty verify applies its fail-closed defaults"
		summary "Policy: none, osty verify used its fail-closed defaults." ""
		return 0
	fi
	log "osty policy validate $policy"
	"$osty" policy validate "$policy" >&2 || die 1 "osty policy validate rejected $policy"
	summary "Policy: \`$policy\` passed \`osty policy validate\`." ""
}

import_airgap() {
	local args
	if [ -z "${AIRGAP_ARCHIVE:-}" ]; then
		return 0
	fi
	[ -f "$AIRGAP_ARCHIVE" ] || die 1 "airgap-archive $AIRGAP_ARCHIVE does not exist in $PWD"
	[ -n "${AIRGAP_BRAIN_PUBLIC_KEY:-}" ] || die 2 "airgap-archive needs airgap-brain-public-key"
	if [ -z "$cache" ]; then
		cache="$(mktemp "$state_dir/osty-edge-cache-XXXXXX")"
	fi
	args=(airgap import --archive "$AIRGAP_ARCHIVE" --brain-public-key "$AIRGAP_BRAIN_PUBLIC_KEY" --cache "$cache")
	if [ -n "${AIRGAP_MANIFEST_PUBLIC_KEY:-}" ]; then
		args+=(--manifest-public-key "$AIRGAP_MANIFEST_PUBLIC_KEY")
	fi
	log "osty ${args[*]}"
	"$osty" "${args[@]}" >&2 || die 1 "osty airgap import rejected $AIRGAP_ARCHIVE"
	summary "Intelligence: \`$AIRGAP_ARCHIVE\` passed signature, chain and downgrade checks and was imported with \`osty airgap import\`." ""
}

run_verify() {
	local policy="$1" lockfile="$2" verdict_path code fields total allowed quarantined blocked status
	local args=(verify --lockfile "$lockfile" --origin "${ORIGIN:-prod-ci}" --json)
	if [ -n "$cache" ]; then
		args+=(--cache "$cache")
	fi
	if [ -n "$policy" ]; then
		args+=(--policy "$policy")
	fi
	verdict_path="$(mktemp "$state_dir/osty-verify-XXXXXX")"
	log "osty ${args[*]}"
	set +e
	"$osty" "${args[@]}" >"$verdict_path"
	code=$?
	set -e
	verify_code="$code"
	set_output exit-code "$code"
	set_output verdict-path "$verdict_path"
	if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
		die "$code" "osty verify exited $code before it produced a report"
	fi
	fields="$(read_report fields "$verdict_path")" || die 1 "osty verify exited $code without a JSON report"
	total="$(report_field "$fields" total)"
	allowed="$(report_field "$fields" allowed)"
	quarantined="$(report_field "$fields" quarantined)"
	blocked="$(report_field "$fields" blocked)"
	set_output blocked "$blocked"
	set_output quarantined "$quarantined"
	set_output allowed "$allowed"
	set_output verdict-json "$(read_report compact "$verdict_path")"
	status="passed"
	if [ "$code" -ne 0 ]; then
		status="held or blocked"
	fi
	log "osty verify $status $lockfile: total=$total allowed=$allowed quarantined=$quarantined blocked=$blocked"
	summary "### Osty verify: $status" "" \
		"| Lockfile | Total | Allowed | Quarantined | Blocked |" \
		"| --- | ---: | ---: | ---: | ---: |" \
		"| \`$lockfile\` | $total | $allowed | $quarantined | $blocked |" ""
	if [ "$code" -ne 0 ]; then
		summary "| Ecosystem | Package | Version | Decision | Verdict | Reasons |" \
			"| --- | --- | --- | --- | --- | --- |"
		summary "$(read_report rows "$verdict_path")" ""
	fi
}

run_stamp() {
	local out="${STAMP_OUT:-provenance.json}" attestation
	local args=(stamp --artifact-digest "$STAMP_ARTIFACT_DIGEST" --out "$out")
	if [ -n "${STAMP_SIGNING_KEY:-}" ]; then
		args+=(--signing-key "$STAMP_SIGNING_KEY")
	fi
	log "osty stamp --artifact-digest $STAMP_ARTIFACT_DIGEST --out $out"
	"$osty" "${args[@]}" || die 1 "osty stamp could not sign $STAMP_ARTIFACT_DIGEST"
	attestation="$(absolute_path "$out")"
	summary "### Osty stamp" "" "Signed an Ed25519 provenance attestation for \`$STAMP_ARTIFACT_DIGEST\` at \`$out\`."
	if [ -n "${STAMP_PUBLIC_KEY:-}" ]; then
		"$osty" stamp verify --attestation "$out" --public-key "$STAMP_PUBLIC_KEY" --artifact-digest "$STAMP_ARTIFACT_DIGEST" >&2 || die 1 "osty stamp verify rejected $out"
		summary "" "\`osty stamp verify\` accepted it against \`$STAMP_PUBLIC_KEY\`."
	fi
	summary ""
	set_output attestation-path "$attestation"
}

eval_home() {
	case "$1" in
	"~") printf '%s' "$HOME" ;;
	\~/*) printf '%s/%s' "$HOME" "${1#\~/}" ;;
	*) printf '%s' "$1" ;;
	esac
}

# Shared by xray and site: validates fail-on and grace, picks the baseline, and fills GATE_COMMON.
gate_setup() {
	command -v python3 >/dev/null 2>&1 || die 1 "python3 is required for mode ${MODE:-xray}"
	local fail_on="${FAIL_ON:-kev,critical}" grace="${GRACE:-kev=14d,critical=30d}" rule tok
	for rule in ${fail_on//,/ }; do
		case "$rule" in
		kev | critical | high | any | none) ;;
		*) die 2 "fail-on must be a comma-separated list of kev, critical, high, any or none, got \"$fail_on\"" ;;
		esac
	done
	for tok in ${grace//,/ }; do
		[[ "$tok" =~ ^((kev|critical|high|any)=)?([0-9]+d|0|forever)$ ]] ||
			die 2 "grace must look like kev=14d,critical=30d, 0 or forever, got \"$grace\""
	done
	BASELINE_FILE=""
	CREATE_BASELINE=true
	case "${BASELINE:-auto}" in
	none) ;;
	auto)
		[ -n "${OSTY_BASELINE_DIR:-}" ] || die 2 "baseline auto needs OSTY_BASELINE_DIR; set baseline to a file path or none"
		BASELINE_FILE="$OSTY_BASELINE_DIR/baseline.json"
		;;
	*) BASELINE_FILE="$BASELINE" ;;
	esac
	# Pull requests read a baseline but never start one: only pushes and scheduled runs do.
	case "${GITHUB_EVENT_NAME:-}" in
	pull_request | pull_request_target | merge_group) CREATE_BASELINE=false ;;
	esac
	GATE_COMMON=(--fail-on "$fail_on" --grace "$grace" --create-baseline "$CREATE_BASELINE")
	if [ -n "$BASELINE_FILE" ]; then GATE_COMMON+=(--baseline "$BASELINE_FILE"); fi
	if [ -n "${SARIF:-}" ]; then GATE_COMMON+=(--sarif "$SARIF"); fi
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then GATE_COMMON+=(--summary "$GITHUB_STEP_SUMMARY"); fi
	if [ -n "${GITHUB_OUTPUT:-}" ]; then GATE_COMMON+=(--outputs "$GITHUB_OUTPUT"); fi
}

# Runs the gate and turns its exit code into the step's result.
gate_run() {
	local what=$1 gate_code=0
	shift
	python3 -I "$GITHUB_ACTION_PATH/scripts/xray_gate.py" "$@" "${GATE_COMMON[@]}" || gate_code=$?
	if [ -n "$BASELINE_FILE" ] && [ "${BASELINE:-auto}" != "auto" ] && [ "$CREATE_BASELINE" = true ] && git -C "$(dirname "$BASELINE_FILE")" status --porcelain -- "$(basename "$BASELINE_FILE")" 2>/dev/null | grep -q '^??'; then
		echo "::warning title=osty-action::Started a baseline at $BASELINE_FILE. Commit it, or deadlines restart on every run."
	fi
	case "$gate_code" in
	0) ;;
	1) die 1 "$what found vulnerabilities matching fail-on (${FAIL_ON:-kev,critical})" ;;
	*) exit "$gate_code" ;;
	esac
}

run_xray() {
	local report args=(xray --format json) entry
	gate_setup
	report="$(mktemp "$state_dir/osty-xray-XXXXXX")"
	if [ "${REACHABILITY:-auto}" = "off" ]; then
		args+=(--reachability off)
	elif docker info >/dev/null 2>&1; then
		args+=(--pull-analyzers)
	else
		log "Docker is not available; running without code analysis"
		args+=(--reachability off)
	fi
	for entry in ${DEPENDENCY_CACHE//,/ }; do
		case "$entry" in
		maven=* | cargo=* | npm=* | pypi=*) ;;
		*) die 2 "dependency-cache entries must look like maven=<dir>, cargo=<dir>, npm=<dir> or pypi=<dir>, got \"$entry\"" ;;
		esac
		entry="${entry%%=*}=$(eval_home "${entry#*=}")"
		[ -d "${entry#*=}" ] || die 2 "dependency-cache directory ${entry#*=} does not exist"
		args+=(--dependency-cache "$entry")
	done
	args+=(--out "$report")
	log "osty ${args[*]}"
	"$osty" "${args[@]}" || die 1 "osty xray failed"
	set_output report-path "$report"
	gate_run "osty xray" --report "$report"
}

run_site() {
	[ -n "${SITE_URL:-}" ] || die 2 "mode site needs url, such as url: https://example.com"
	case "$SITE_URL" in
	https://* | http://*) ;;
	*) die 2 "url must start with https:// or http://, got \"$SITE_URL\"" ;;
	esac
	gate_setup
	local site_dir report scan_code=0 extra=()
	site_dir="$(mktemp -d "$state_dir/osty-site-XXXXXX")"
	report="$(mktemp "$state_dir/osty-site-report-XXXXXX")"
	log "checking $SITE_URL passively: the page and the scripts it loads"
	python3 -I "$GITHUB_ACTION_PATH/scripts/site_scan.py" --url "$SITE_URL" --out "$site_dir/scan" || scan_code=$?
	case "$scan_code" in
	0) ;;
	3)
		{ [ -n "${GITHUB_STEP_SUMMARY:-}" ] && printf '### Osty site check: incomplete\n\nCould not fetch %s, so nothing was checked.\n' "$SITE_URL" >>"$GITHUB_STEP_SUMMARY"; } || true
		set_output result incomplete
		set_output exit-code 3
		exit 3
		;;
	*) exit "$scan_code" ;;
	esac
	set_output site-path "$site_dir/scan/site.json"
	if python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["detections"] else 1)' "$site_dir/scan/site.json"; then
		(cd "$site_dir/scan" && "$osty" xray --format json --reachability off --out "$report") || die 1 "osty xray failed"
		set_output report-path "$report"
		extra=(--report "$report")
	fi
	gate_run "osty site check" --site "$site_dir/scan/site.json" ${extra[@]+"${extra[@]}"}
}

main() {
	local policy lockfile
	local fail_on_block="${FAIL_ON_BLOCK:-true}"
	is_true "$fail_on_block" || true
	resolve_osty
	cd "${WORKING_DIRECTORY:-.}" || die 1 "working-directory ${WORKING_DIRECTORY:-.} does not exist"
	"$osty" version >&2
	case "${MODE:-xray}" in
	xray)
		run_xray
		return 0
		;;
	site)
		run_site
		return 0
		;;
	verify) ;;
	*) die 2 "mode must be xray, site or verify, got \"${MODE}\"" ;;
	esac
	policy="$(resolve_policy)"
	validate_policy "$policy"
	import_airgap
	lockfile="$(resolve_lockfile)"
	if [ -n "$lockfile" ]; then
		run_verify "$policy" "$lockfile"
	elif [ -z "${STAMP_ARTIFACT_DIGEST:-}" ]; then
		die 2 "no lockfile found in $PWD; set lockfile to one of ${lockfile_candidates[*]}"
	else
		log "no lockfile found; skipping osty verify and signing provenance only"
	fi
	if [ -n "${STAMP_ARTIFACT_DIGEST:-}" ]; then
		run_stamp
	fi
	if [ "$verify_code" -ne 0 ]; then
		if is_true "$fail_on_block"; then
			die "$verify_code" "osty verify held or blocked dependencies in $lockfile"
		fi
		log "fail-on-block is false; recording the blocked verdict and passing"
	fi
}

main "$@"

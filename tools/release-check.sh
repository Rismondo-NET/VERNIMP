#!/usr/bin/env bash
# Before tagging:    tools/release-check.sh commit SHA (all 40 digits)
# Before publishing: tools/release-check.sh vX.Y.Z path/vernimp-X.Y.Z.tar.gz notes.md
# After publishing:  tools/release-check.sh vX.Y.Z (package and notes only, not the CI run)
# Run only for trusted builds. This runs the installer from the archive.
set -euo pipefail
export LC_ALL=C
umask 077

fail() { printf 'release-check: %s\n' "$1" >&2; exit 1; }
part='(0|[1-9][0-9]{0,8})'
tag_pattern="^v${part}[.]${part}[.]$part$"
work=$(mktemp -d) || fail 'cannot create temporary directory'
trap 'rm -rf -- "$work"' EXIT
repo=Rismondo-NET/VERNIMP
api() { gh api "repos/$repo/$1" "${@:2}" 2>/dev/null || fail "cannot read $1 from GitHub"; }
# A pull request run tests a merge that differs from the released commit. Only a
# manual run of the workflow tests the commit itself, always completely.
# tools/test-release-check.sh compares the names with .github/workflows/ci.yml.
newest_run() {
    api "actions/workflows/ci.yml/runs?head_sha=$1&event=workflow_dispatch&per_page=100" > "$work/runs"
    # The newest run decides, so a later failure is not hidden by an older success.
    jq -er --arg repo "$repo" --arg commit "$1" '
        select((.workflow_runs | type == "array") and .total_count == (.workflow_runs | length) and
            all(.workflow_runs[] | .id, .run_number; type == "number" and . > 0 and . == floor) and
            all(.workflow_runs | map(.id), map(.run_number); length == (unique | length))) |
        .workflow_runs | max_by(.run_number) |
        select(.path == ".github/workflows/ci.yml" and .event == "workflow_dispatch" and .head_sha == $commit and
            .repository.full_name == $repo and .head_repository.full_name == $repo and
            .status == "completed" and .conclusion == "success") | "\(.id) \(.run_attempt)"' "$work/runs" 2>/dev/null ||
        fail "no successful full CI run on $1: gh workflow run ci.yml --ref main"
}
full_run() {
    local commit=$1 found again run attempt
    [[ $commit =~ ^[0-9a-f]{40}$ ]] || fail 'expected a full commit ID'
    api "compare/$commit...main" --jq .status > "$work/main"
    grep -Eqx 'ahead|identical' "$work/main" || fail "commit $commit is not on main"
    # The commit brings its own workflow. An older one may test less.
    api "contents/.github/workflows/ci.yml?ref=$commit" --jq .sha > "$work/workflow"
    api 'contents/.github/workflows/ci.yml?ref=main' --jq .sha > "$work/workflow-main"
    grep -Eqx '[0-9a-f]{40}' "$work/workflow" && cmp -s "$work/workflow" "$work/workflow-main" ||
        fail "commit $commit has another CI workflow than main"
    found=$(newest_run "$commit") || exit 1
    [[ $found =~ ^[1-9][0-9]*\ [1-9][0-9]*$ ]] || fail 'invalid CI run'
    read -r run attempt <<< "$found"
    api "actions/runs/$run/jobs?filter=latest&per_page=100" > "$work/jobs"
    jq -e --arg commit "$commit" --argjson run "$run" --argjson attempt "$attempt" '
        ([("Classify changes", "Pictures and history", "Go / other", "Checks, history and Windows setup",
            "Verify all checks"), "Go / \(range(1; 8))", "E2E / \(range(1; 8))",
            "Console and Edge / \(range(1; 3))", "Windows agent and worker / \(range(1; 3))"] | sort) as $names |
        (.jobs | type == "array") and .total_count == ($names | length) and ([.jobs[].name] | sort) == $names and
        all(.jobs[]; .run_id == $run and .run_attempt == $attempt and .head_sha == $commit and
            .status == "completed" and
            .conclusion == (if .name == "Pictures and history" then "skipped" else "success" end))
    ' "$work/jobs" >/dev/null 2>&1 || fail "CI run $run is not a complete full run"
    # A new run or attempt may have started between the two answers.
    again=$(newest_run "$commit") || exit 1
    [[ $again == "$found" ]] || fail 'the newest CI run changed during the check'
    printf 'Full CI run %s passed on %s\n' "$run" "$commit"
}
if [[ $# == 2 && $1 == commit ]]; then full_run "$2"; exit; fi
[[ $# == 1 || $# == 3 ]] || fail 'usage: release-check.sh commit SHA | vX.Y.Z [vernimp-X.Y.Z.tar.gz notes.md]'
tag=$1
[[ $tag =~ $tag_pattern ]] || fail 'expected a stable tag vMAJOR.MINOR.PATCH'
version=${tag#v}
name=vernimp-$version.tar.gz
# Released updaters reject unknown assets in release.candidate() (internal/updates/github.go).
# Put SHA-256 in the notes. Publishing a .sha256 file would hide the update.
if [[ $# == 3 ]]; then
    [[ ${2##*/} == "$name" && -f $2 && -r $2 ]] || fail "expected a readable $name"
    archive=$(realpath -- "$2")
    (( $(stat -c %s -- "$archive") <= 536870912 )) || fail 'archive exceeds the updater limit of 512 MiB'
    notes=$3
    [[ -f $notes && -r $notes ]] || fail 'cannot read notes file'
    commit=$(git rev-parse --verify "refs/tags/$tag^{commit}" 2>/dev/null) || fail 'cannot resolve local tag to a commit'
    full_run "$commit"
else
    release=$work/release.json
    api "releases/tags/$tag" > "$release"
    jq -e --arg tag "$tag" '.tag_name == $tag and .draft == false and .prerelease == false and
        (.published_at | type == "string" and length > 0) and (.id | type == "number" and . > 0)' "$release" >/dev/null 2>&1 ||
        fail 'expected a published stable release for this tag'
    jq -e --arg name "$name" '(.assets | length == 1) and (.assets[0] |
        .name == $name and .state == "uploaded" and (.id | type == "number" and . > 0 and . == floor) and
        (.size | type == "number" and . > 0 and . <= 536870912))' "$release" >/dev/null ||
        fail "expected exactly one uploaded asset, $name (up to 512 MiB)"
    digest=$(jq -r '.assets[0].digest' "$release")
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'missing or invalid GitHub SHA-256'
    notes=$work/notes
    jq -r '.body // ""' "$release" > "$notes"
    commit=$(api "commits/refs/tags/$tag" --jq .sha)
    [[ $commit =~ ^[0-9a-f]{40}$ ]] || fail 'invalid tag commit'
    latest=$(api releases/latest --jq .tag_name)
    [[ $latest =~ $tag_pattern ]] || fail 'invalid latest tag'
    if [[ $latest == "$tag" ]]; then
        api 'releases?per_page=100' --paginate > "$work/pages"
        jq -se --arg tag "$tag" --arg pattern "$tag_pattern" '
            def parts: ltrimstr("v") | split(".") | map(tonumber);
            length > 0 and all(.[][] | select(.draft == false and .prerelease == false) |
                .tag_name | select(. != $tag); test($pattern) and (parts < ($tag | parts)))
        ' "$work/pages" >/dev/null 2>&1 || fail 'latest must be higher than every other published stable tag'
    fi
    archive=$work/$name
    api "releases/assets/$(jq -r '.assets[0].id' "$release")" -H 'Accept: application/octet-stream' > "$archive"
    [[ $(stat -c %s -- "$archive") == "$(jq -r '.assets[0].size' "$release")" ]] || fail 'GitHub asset size mismatch'
fi
sum=$(sha256sum < "$archive")
sum=${sum%% *}
if [[ $# == 1 && ${digest:-} != "sha256:$sum" ]]; then fail 'GitHub SHA-256 mismatch'; fi
grep -Eq "(^|[^[:alnum:].])v?${version//./[.]}([^[:alnum:].+-]|[.]($|[[:space:]])|[.]tar[.]gz([^[:alnum:]]|$)|$)" -- "$notes" ||
    fail "notes must name version $version"
IFS=. read -r major minor patch <<< "$version"
if (( major > 0 || minor > 1 || (minor == 1 && patch >= 55) )); then
    grep -Eiq "(^|[^[:alnum:]])$sum([^[:alnum:]]|$)" -- "$notes" || fail "notes must include SHA-256 $sum"
fi

mkdir "$work/unpacked"
tar -xzf "$archive" -C "$work/unpacked" --no-same-owner --no-same-permissions 2>/dev/null || fail 'cannot unpack archive'
dir=$work/unpacked/vernimp-release
printf '%s\n' "$version" | cmp -s - "$dir/VERSION" || fail 'VERSION differs from tag'
jq -e --arg v "$version" --arg commit "$commit" '
    .version == $v and .agent_version == $v and .commit == $commit
' "$dir/release-manifest.json" >/dev/null 2>&1 || fail 'manifest version, agent_version or commit differs from tag'
env -i PATH=/usr/bin:/bin "$dir/vernimp-installer" verify-release --release "$dir" \
    --archive "$archive" --expect-sha256 "$sum" >/dev/null 2>&1 || fail 'verify-release failed for unpacked files'
printf '%s verified (%s), SHA-256 %s\n' "$tag" "$commit" "$sum"

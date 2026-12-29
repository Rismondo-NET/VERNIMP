#!/usr/bin/env bash
# Synthetic packages and a local stand-in for the public GitHub API.
set -euo pipefail
check=$(realpath "$(dirname "$0")/release-check.sh")
workflow=$(realpath "$(dirname "$0")/../.github/workflows/ci.yml")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir vernimp-release bin
export PATH="$work/bin:$PATH"
commit=0123456789abcdef0123456789abcdef01234567
echo "$commit" >commit
cat >bin/git <<'GIT'
#!/usr/bin/env bash
[[ $* == "rev-parse --verify refs/tags/$(cat tag)^{commit}" ]] && cat commit
GIT
cat >bin/gh <<'GH'
#!/usr/bin/env bash
set -eu
[[ $1 == api && $2 == repos/Rismondo-NET/VERNIMP/* ]]
case ${2#repos/Rismondo-NET/VERNIMP/} in
    "releases/tags/$(cat tag)") cat release ;;
    "commits/refs/tags/$(cat tag)") cat commit ;;
    "compare/$(cat commit)...main") cat main ;;
    "contents/.github/workflows/ci.yml?ref=$(cat commit)") cat workflow ;;
    'contents/.github/workflows/ci.yml?ref=main') cat workflow-main ;;
    "actions/workflows/ci.yml/runs?head_sha=$(cat commit)&event=workflow_dispatch&per_page=100") cat runs; if [[ -f next ]]; then mv next runs; fi ;;
    'actions/runs/7/jobs?filter=latest&per_page=100') cat jobs ;;
    releases/latest) cat latest ;;
    'releases?per_page=100') [[ $3 == --paginate ]] && cat pages ;;
    releases/assets/42) [[ $4 == 'Accept: application/octet-stream' ]] && cat "vernimp-$(cut -c2- tag).tar.gz" ;;
    *) exit 1 ;;
esac
GH
cat >vernimp-release/vernimp-installer <<'VERIFY'
#!/usr/bin/env bash
set -eu
[[ $1 == verify-release && $2 == --release && $4 == --archive && $6 == --expect-sha256 ]]
[[ $(sha256sum < "$5") == "$7  -" ]]
cd "$3"
sha256sum --check files
VERIFY
chmod +x bin/* vernimp-release/vernimp-installer
package() {
    version=$1
    tag=v$version
    archive=vernimp-$version.tar.gz
    echo "$tag" >tag
    cp tag latest
    echo "$version" >vernimp-release/VERSION
    echo "{\"version\":\"$version\",\"agent_version\":\"$version\",\"commit\":\"$commit\"}" >vernimp-release/release-manifest.json
    (cd vernimp-release && sha256sum VERSION >files)
    pack
}
pack() {
    tar -czf "$archive" vernimp-release
    sum=$(sha256sum < "$archive")
    sum=${sum%% *}
    echo "VERNIMP $version" >notes
    if [[ $version != 0.1.54 ]]; then echo "SHA-256: $sum" >>notes; fi
    jq -n --arg tag "$tag" --rawfile body notes --arg name "$archive" --arg digest "sha256:$sum" \
        --argjson size "$(stat -c %s "$archive")" '{
        id: 1, tag_name: $tag, draft: false, prerelease: false, published_at: "2026-12-01", body: $body,
        assets: [{id: 42, name: $name, state: "uploaded", size: $size, digest: $digest}]
    }' >release
    jq '[., {tag_name:"v0.1.9",draft:false,prerelease:false},
        {tag_name:"v1.0.0",draft:true,prerelease:false},{tag_name:"v2.0.0",draft:false,prerelease:true}]' release >pages
}
reject() {
    local why=$1
    shift
    if "$check" "$@" >log 2>&1 || ! grep -Fq "$why" log || [[ $(grep -vc '^Full CI run 7 passed on ' log) != 1 ]]; then
        echo "Expected one failure mentioning $why" >&2
        cat log >&2
        exit 1
    fi
}
bad_release() {
    cp release original
    jq "$1" original >release
    reject "$2" "$tag"
    mv original release
}
# The jobs come from the workflow, so a new, renamed or removed job fails here.
# Anything that this small reader does not know is an error, not a missing job.
job_names() {
    awk '
        function bad(why) { print "Unknown workflow syntax: " why > "/dev/stderr"; failed = 1; exit 1 }
        function out(  i, n, part, text, at, before, after) {
            if (job == "") return
            if (name == "") bad(job " has no name")
            if (!strategy && name !~ /\$\{\{/) { print name; return }
            text = "${{ matrix." key " }}"
            at = index(name, text)
            if (count != 1 || !at) bad(job)
            before = substr(name, 1, at - 1); after = substr(name, at + length(text))
            if (before after ~ /\$\{\{/) bad(job)
            n = split(list, part, /, */)
            for (i = 1; i <= n; i++) print before part[i] after
        }
        /^jobs:/ { if ($0 != "jobs:") bad($0); on = 1; next }
        !on || /^ *(#.*)?$/ { next }
        /^[^ ]/ { bad($0) }
        /^ ? ?[^ ]/ {
            if ($0 !~ /^  [a-z0-9_-]+:$/) bad($0)
            out(); job = $1; name = ""; count = matrix = strategy = 0; next
        }
        /^    ["\047]?(uses|with|secrets)/ { bad($0) }
        /^    name:/ { if (name != "") bad($0); name = substr($0, 11); if (name !~ /^[A-Z]/ || name ~ /#/) bad($0) }
        /^    ["\047]?strategy/ { if ($0 != "    strategy:" || strategy++) bad($0) }
        /^ +["\047]?matrix["\047]?:/ { if ($0 != "      matrix:" || !strategy) bad($0); matrix = 1; next }
        /^ ? ? ? ? ? ?[^ ]/ { matrix = 0 }
        matrix {
            if ($0 !~ /^        [a-z]+: \[[0-9]+(, [0-9]+)*\]$/) bad($0)
            key = substr($1, 1, length($1) - 1); list = $0; gsub(/^[^[]*\[|\]$/, "", list); count++
        }
        END { if (!failed && !on) bad("no jobs"); if (!failed) out(); if (failed) exit 1 }
    ' "$1"
}
job_names "$workflow" >names
unknown() {
    awk -v line="$1" '/^  verify:$/ { print line "\n    name: New\n    runs-on: ubuntu-24.04" } { print }' "$workflow" >changed
    if job_names changed >changed-names 2>/dev/null && cmp -s names changed-names; then
        echo "The reader missed a job: $1" >&2
        exit 1
    fi
}
for line in '  newjob:' '  newjob: # more checks' '  NewJob:' '  "newjob":' '  newjob: {}'; do unknown "$line"; done
misread() {
    sed "$1" "$workflow" >changed
    cmp -s "$workflow" changed && { echo "The control changed nothing: $1" >&2; exit 1; }
    if job_names changed >/dev/null 2>&1; then echo "The reader accepted: $1" >&2; exit 1; fi
}
misread 's/^        part: \[/        os: [1, 2]\n&/'
misread 's/matrix\.part/matrix.other/'
misread 's/^    name: Go \/ other$/&\n    strategy: { matrix: { part: [1, 2] } }/'
misread 's/^    name: Go \/ other$/&\n    strategy:\n      matrix:/'
misread 's/^    name: Go \/ other$/&\n    name: Other/'
misread 's/^    name: Go \/ other$/&\n    uses: .\/.github\/workflows\/other.yml/'
misread 's/^jobs:$/other:/'
jq -Rn --arg commit "$commit" '[inputs | {name: ., run_id: 7, run_attempt: 2, head_sha: $commit, status: "completed",
    conclusion: (if . == "Pictures and history" then "skipped" else "success" end)}] |
    {total_count: length, jobs: .}' names >jobs
jq -n --arg commit "$commit" '"Rismondo-NET/VERNIMP" as $repo | {total_count: 1, workflow_runs: [{id: 7, run_number: 12, run_attempt: 2, path: ".github/workflows/ci.yml",
    event: "workflow_dispatch", head_sha: $commit, status: "completed", conclusion: "success",
    repository: {full_name: $repo}, head_repository: {full_name: $repo}}]}' >runs
echo identical >main
echo "$commit" >workflow
cp workflow workflow-main
bad_run() {
    cp "$1" original
    jq "$2" original >"$1"
    cmp -s original "$1" && { echo "The control changed nothing: $2" >&2; exit 1; }
    reject "$3" commit "$commit"
    mv original "$1"
}
"$check" commit "$commit"
echo ahead >main
"$check" commit "$commit"
for state in behind diverged ''; do
    echo "$state" >main
    reject 'not on main' commit "$commit"
done
echo identical >main
reject 'cannot read compare' commit "${commit/0/f}"
for bad in '' main "${commit%?}" "${commit}0" "v0.1.55"; do reject 'full commit ID' commit "$bad"; done
echo "${commit/0/f}" >workflow-main
reject 'another CI workflow' commit "$commit"
echo null | tee workflow >workflow-main
reject 'another CI workflow' commit "$commit"
echo "$commit" | tee workflow >workflow-main
for change in '.workflow_runs=[]' 'del(.workflow_runs)' '.workflow_runs[0].path=".github/workflows/other.yml"' \
    '.workflow_runs[0].event="schedule"' '.workflow_runs[0].event="pull_request"' '.workflow_runs[0].head_sha=("f"*40)' \
    '.workflow_runs[0].status="in_progress"' '.workflow_runs[0].conclusion="failure"' \
    '.workflow_runs[0].conclusion="cancelled"' '.workflow_runs[0].conclusion=null' \
    '.workflow_runs[0].repository.full_name="example/VERNIMP"' \
    '.workflow_runs[0].head_repository.full_name="example/VERNIMP"' \
    '.total_count=2 | .workflow_runs+=[.workflow_runs[0]+{id:6,run_number:13,conclusion:"failure"}]' \
    '.total_count=2 | .workflow_runs+=[.workflow_runs[0]+{id:8}]' '.total_count=2 | .workflow_runs+=[.workflow_runs[0]+{run_number:11}]' \
    'del(.workflow_runs[0].run_number)' '.workflow_runs[0].run_number="12"' '.workflow_runs[0].run_number=0' \
    '.total_count=2 | .workflow_runs+=[.workflow_runs[0]+{id:null,run_number:11,conclusion:"failure"}]' \
    '.total_count=2 | .workflow_runs+=[.workflow_runs[0]+{id:"6",run_number:11}]' '.total_count=101' 'del(.total_count)' '.workflow_runs={"0":.workflow_runs[0]}' \
    '.total_count=2 | .workflow_runs=[.workflow_runs[0]+{id:8,run_number:13,status:"queued",conclusion:null}]+.workflow_runs'; do
    bad_run runs "$change" 'no successful full CI run'
done
bad_run runs '.workflow_runs[0].id="7/x"' 'no successful full CI run'
bad_run runs 'del(.workflow_runs[0].run_attempt)' 'invalid CI run'
bad_run runs '.workflow_runs[0].run_attempt=3' 'not a complete full run'
cp runs passed
jq '.workflow_runs[0] |= (.run_attempt=3 | .status="in_progress" | .conclusion=null)' runs >next
reject 'no successful full CI run' commit "$commit"
cp passed runs
jq '.workflow_runs[0].id=8' runs >next
reject 'changed during the check' commit "$commit"
mv passed runs
# Every job must be there with its own result. The other fields have one rule
# for all jobs, so one job shows that each of them counts.
for i in $(seq 0 $(($(wc -l <names) - 1))); do
    bad_run jobs "del(.jobs[$i]) | .total_count-=1" 'not a complete full run'
    bad_run jobs ".jobs[$i].conclusion |= (if . == \"success\" then \"skipped\" else \"success\" end)" 'not a complete full run'
done
for change in 'del(.jobs[3])' '.jobs[3].conclusion="failure"' '.jobs[3].conclusion=null' '.jobs[3].status="in_progress"' \
    '.jobs[3].head_sha=("f"*40)' '.jobs[3].run_id=8' 'del(.jobs[3].run_attempt)' '.jobs[3].name="Other"'; do
    bad_run jobs "$change" 'not a complete full run'
done
bad_run jobs '.jobs+=[.jobs[0]] | .total_count+=1' 'not a complete full run'
bad_run jobs '.jobs |= (to_entries | map({key: (.key | tostring), value}) | from_entries)' 'not a complete full run'
bad_run jobs '.jobs=[] | .total_count=0' 'not a complete full run'
package 0.1.54
"$check" "$tag"
package 0.1.55
"$check" "$tag" "$archive" notes
cp runs passed
echo '{"workflow_runs":[]}' >runs
reject 'no successful full CI run' "$tag" "$archive" notes
"$check" "$tag"
mv passed runs
reject usage "$tag" "$archive"
for bad in "$commit" 0.1.55 v0.01.55 v0.1.55-rc v0.1.1234567890 '--help'; do reject 'stable tag' "$bad"; done
reject 'readable' "$tag" notes notes
reject 'notes file' "$tag" "$archive" absent
reject 'local tag' v0.1.54 vernimp-0.1.54.tar.gz notes
for change in '.draft=true' '.prerelease=true' '.published_at=null' '.tag_name="v0.1.56"' '.id=0'; do
    bad_release "$change" 'published stable'
done
for change in '.assets=[]' '.assets+=[{name:"extra.sha256"}]' '.assets[0].name="other"' \
    '.assets[0].state="open"' '.assets[0].size=536870913' '.assets[0].id=0'; do
    bad_release "$change" 'one uploaded asset'
done
bad_release '.assets[0].size+=1' 'size mismatch'
bad_release '.assets[0].digest=null' 'invalid GitHub SHA-256'
bad_release '.assets[0].digest="sha256:"+("0"*64)' 'GitHub SHA-256 mismatch'
bad_release '.body="v0.1.55"' 'notes must include'
bad_release '.body |= sub("\\n$";"0")' 'notes must include'
bad_release '.body |= sub("0.1.55";"0.1.550")' 'notes must name'
echo invalid >commit
reject 'invalid tag commit' "$tag"
echo "$commit" >commit
echo invalid >latest
reject 'invalid latest tag' "$tag"
cp tag latest
echo '[{"tag_name":"v0.1.100","draft":false,"prerelease":false}]' >>pages
reject 'latest must be higher' "$tag"
echo v0.1.100 >latest
"$check" "$tag"
for field in version agent_version commit; do
    package 0.1.55
    jq --arg key "$field" '.[$key]="wrong"' vernimp-release/release-manifest.json >changed
    mv changed vernimp-release/release-manifest.json
    pack
    reject 'manifest version' "$tag"
done
package 0.1.55
echo 0.1.54 >vernimp-release/VERSION
pack
reject 'VERSION differs' "$tag"
echo 0.1.55 >vernimp-release/VERSION
echo broken >vernimp-release/files
pack
reject 'verify-release failed' "$tag"
package 0.1.54
echo broken >"$archive"
reject 'cannot unpack' "$tag" "$archive" notes
truncate -s 536870913 "$archive"
reject 'updater limit' "$tag" "$archive" notes
echo 'Release checks passed.'

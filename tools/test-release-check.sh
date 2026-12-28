#!/usr/bin/env bash
# Synthetic packages and a local stand-in for the public GitHub API.
set -euo pipefail
check=$(realpath "$(dirname "$0")/release-check.sh")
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
    if "$check" "$@" >log 2>&1 || ! grep -Fq "$why" log || [[ $(wc -l <log) != 1 ]]; then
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
package 0.1.54
"$check" "$tag"
package 0.1.55
"$check" "$tag" "$archive" notes
"$check" "$tag"
reject usage "$tag" "$archive"
for bad in 0.1.55 v0.01.55 v0.1.55-rc v0.1.1234567890 '--help'; do reject 'stable tag' "$bad"; done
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

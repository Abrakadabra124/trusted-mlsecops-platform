ARG SOURCE_DATE_EPOCH=1785898268
FROM docker.io/kindest/local-path-provisioner@sha256:77ab4466418c90f8a651cdec58ef864977eeb755c3ec83791c1d4b0d9259c938 AS stock
# golang:1.27.5-bookworm, linux/amd64 manifest
FROM docker.io/library/golang@sha256:98a349c745bacbe5a9d82c4bdf1547eae9ce476a7e40a950b9b3fde86dc958f4 AS build
ARG SOURCE_DATE_EPOCH
ENV GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly \
    GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 \
    GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org LC_ALL=C
WORKDIR /src
RUN <<'SOURCE'
set -eu
test "$(go env GOVERSION)" = go1.27.5
rev=49b2be8e26d6d34c9afaa21fa33108d2e82f8955
curl -fsSL --retry 3 "https://codeload.github.com/rancher/local-path-provisioner/tar.gz/$rev" -o /tmp/upstream.tgz
echo '2b95efae90cd01de97dd9809739d24b0ad2ccaded6e86e308f71733b690b3de8  /tmp/upstream.tgz' | sha256sum -c -
tar -xzf /tmp/upstream.tgz --strip-components=1
git init -q .
git fetch -q --depth=1 https://github.com/rancher/local-path-provisioner.git refs/tags/v0.0.37:refs/tags/v0.0.37
test "$(git rev-parse 'v0.0.37^{commit}')" = "$rev"
git reset -q --mixed "$rev"
test "$(git show -s --format=%ct HEAD)" = "$SOURCE_DATE_EPOCH"
test -z "$(git status --porcelain)"
SOURCE

# Select only the three updated modules and their required indirect version increases.
# The unchanged modules retain the sums in the exact upstream tree.
RUN <<'ACQUIRE'
set -eu
go mod edit -require=github.com/klauspost/compress@v1.20.2 \
    -require=golang.org/x/net@v0.64.0 -require=golang.org/x/text@v0.44.0 \
    -require=golang.org/x/mod@v0.42.0 -require=golang.org/x/sync@v0.25.0 \
    -require=golang.org/x/sys@v0.50.0 -require=golang.org/x/term@v0.48.0 \
    -require=golang.org/x/tools@v0.52.0
cat >>go.sum <<'SUM'
github.com/klauspost/compress v1.20.2 h1:v5tiZvm1KGLyg5d5oXdXe3lsSPrbEUiKoXGia//I7Qo=
github.com/klauspost/compress v1.20.2/go.mod h1:LUdAzn7YLVvxLpc7y3V1m40wESHTgc1422pwwBSKYuI=
golang.org/x/mod v0.42.0 h1:ICeL3t2L30ljSPHHxDnR4fqVcBt/zR2zJAb9juavmQg=
golang.org/x/mod v0.42.0/go.mod h1:u5fzIrRInkL8MaO1cbRkUHT64v303YIT5KEqpNr7jRs=
golang.org/x/net v0.64.0 h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=
golang.org/x/net v0.64.0/go.mod h1:gOcQcV4PHo2QhD63hJ2d6hB5KrznRWNqYXmFsfIVSWc=
golang.org/x/sync v0.25.0 h1:dJnifr0nMV8/SBnBvdo4eSGGnrc3O4FFx6IqvtLcmRs=
golang.org/x/sync v0.25.0/go.mod h1:sUUOizhqBxiL6pEWpqNLUiaJn1ShEbZ6BBqskPbjZm0=
golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=
golang.org/x/sys v0.50.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=
golang.org/x/term v0.48.0 h1:G6UU1eiSB8nl3DzeUGt7Mg+2SctI8tPS6Z5/mBt6cOk=
golang.org/x/term v0.48.0/go.mod h1:BRDLHCZr2SUjIeBHHpRyQeC9xzSAVbzY2rvKgafnHf4=
golang.org/x/text v0.44.0 h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=
golang.org/x/text v0.44.0/go.mod h1:S4FR1waQ9LbjQTls97SyRjDaUUVkaM+cXwwuG/G+MwY=
golang.org/x/tools v0.52.0 h1:ryxg4U63oaUYk7uOLTF37n43f4qgtGvqV4Ioit1BaEs=
golang.org/x/tools v0.52.0/go.mod h1:ItcP5UNaVGG+Yc4eIYmaFLNJ4soEopkx5Y2d4lcEurs=
SUM
cat >/tmp/manifests.sha256 <<'PINS'
837b5d9be6d3df2c692c769062418cee427db201bf5f88c46843a9a69e229be2  go.mod
c83a6557ea03dd37dacf16fde8200aa805f4ee9fd21e620197ba3adbc90dbc75  go.sum
PINS
sha256sum -c /tmp/manifests.sha256
go list -mod=readonly -deps . >/tmp/packages
go mod verify
sha256sum -c /tmp/manifests.sha256
ACQUIRE

RUN --network=none <<'BUILD'
#!/bin/bash
set -euo pipefail
export GOPROXY=off
mkdir /out /evidence
go mod verify
go list -mod=readonly -deps . | sort >/evidence/imports
sha256sum /evidence/imports
echo '754e416dfb4c9af49ac5f5544bd58f429b5a0e35dc986c6e186c6856d8648f34  /evidence/imports' | sha256sum -c -
for attempt in first second; do
    GOCACHE="/tmp/cache-$attempt" go build -mod=readonly -trimpath -buildvcs=true \
        -ldflags='-s -w -buildid= -X main.VERSION=v0.0.37+deps.r1' -o "/tmp/$attempt" .
    GOCACHE="/tmp/cache-$attempt" go clean -cache
done
cmp /tmp/first /tmp/second
install -m0755 /tmp/first /out/local-path-provisioner
cd /out
stat -c 'binary_size=%s' local-path-provisioner
sha256sum local-path-provisioner | tee /evidence/binary.sha256
go version -m local-path-provisioner >/evidence/buildinfo
info=/evidence/buildinfo
test "$(head -n1 "$info")" = 'local-path-provisioner: go1.27.5'
awk -F '\t' '$2=="mod" { n++; if ($3!="github.com/rancher/local-path-provisioner" || $4!="v0.0.37+dirty") bad=1 }
             END { exit (n!=1 || bad) }' "$info"
grep -Fxq $'\tpath\tgithub.com/rancher/local-path-provisioner' "$info"
grep -Fxq $'\tbuild\tvcs.revision=49b2be8e26d6d34c9afaa21fa33108d2e82f8955' "$info"
grep -Fxq $'\tbuild\tvcs.modified=true' "$info"
grep -Fxq $'\tbuild\tCGO_ENABLED=0' "$info"
if grep -q '^[[:space:]]*=>' "$info"; then exit 1; fi
awk '$1=="dep" { print $2, $3, $4 }' "$info" | sort >/evidence/modules
sha256sum /evidence/modules
echo '591cd5bd6c353a69d25e6f343fd84990c8a70f8d52de4c3363d07292222d620f  /evidence/modules' | sha256sum -c -
readelf -lW local-path-provisioner >/tmp/segments
if grep -Eq '^[[:space:]]*(INTERP|DYNAMIC)[[:space:]]' /tmp/segments; then exit 1; fi
grep -aFq 'v0.0.37+deps.r1' local-path-provisioner
cd /src
sha256sum -c /tmp/manifests.sha256
test "$(git status --porcelain)" = "$(printf ' M go.mod\n M go.sum')"
BUILD

# Walk the directories of compiled packages up to their module roots. Keep
# original notice paths and contents, including package-specific licenses.
COPY licenses.lock /tmp/expected-licenses.sha256
RUN --network=none <<'LICENSES'
#!/bin/bash
set -euo pipefail
expected=/tmp/expected-licenses.sha256
echo "45627815ef1517c4c07fa4a2cda82c7a1699c7cba07321e27f83b921a27822ba  $expected" | sha256sum -c -
export GOPROXY=off
goroot="$(go env GOROOT)"
go list -deps -f '{{.Dir}}|{{with .Module}}{{.Dir}}{{end}}' . >/tmp/package-dirs
while IFS='|' read -r dir root; do
    case "$root" in
        '') root="$goroot"; prefix=go ;;
        /src) prefix=local-path-provisioner ;;
        /go/pkg/mod/*) prefix="modules/${root#/go/pkg/mod/}" ;;
        *) exit 1 ;;
    esac
    while [[ "$dir" == "$root" || "$dir" == "$root/"* ]]; do
        printf '%s|%s%s\n' "$dir" "$prefix" "${dir#"$root"}"
        [[ "$dir" != "$root" ]] || break
        dir="$(dirname "$dir")"
    done
done </tmp/package-dirs | sort -u >/tmp/notice-dirs
shopt -s nullglob nocaseglob
while IFS='|' read -r dir relative; do
    # nocaseglob needs a pattern even for the extensionless PATENTS name.
    for f in "$dir"/{license*,licence*,copying*,copyright*,notice*,patent[s],patents.*}; do
        [[ ! -L "$f" ]] || exit 1
        name="$(basename "$f")"
        dest="/notices/$relative/$name"
        if [[ -f "$f" && "$name" != *.go ]]; then
            install -D -m0644 "$f" "$dest"
        elif [[ -d "$f" ]]; then
            case "${name,,}" in
                licenses|licences|notices) mkdir -p "$dest"; cp -R "$f/." "$dest/" ;;
            esac
        fi
    done
done </tmp/notice-dirs
cd /notices
test -z "$(find . ! -type f ! -type d -print -quit)"
actual=/evidence/licenses.sha256
find . -type f -print0 | sort -z | xargs -0 sha256sum >"$actual"
if ! diff -u --label expected --label collected "$expected" "$actual" >/tmp/licenses.diff; then
    wc -l "$expected" "$actual" >&2
    sha256sum "$expected" "$actual" >&2
    sed -n '1,60p' /tmp/licenses.diff | cut -c1-240 >&2
    exit 1
fi
find . -type f -exec chmod 0644 {} +
find . -type d -exec chmod 0755 {} +
find . /out -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
LICENSES

FROM scratch AS evidence
COPY --from=build /evidence/ /

FROM stock
COPY --from=build --chown=0:0 --chmod=0755 /out/local-path-provisioner /usr/local/bin/local-path-provisioner
COPY --from=build --chown=0:0 /notices/ /usr/share/licenses/local-path-provisioner-r1/

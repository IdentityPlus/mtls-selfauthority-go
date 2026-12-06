#!/bin/sh
# Builds the selfauthority CLI for every supported platform, with build.sh, into
# bin/<architecture>/<os>/, and writes bin/SHA256SUMS to check the downloaded binaries:
#   cd bin && sha256sum -c SHA256SUMS --ignore-missing
set -e
cd "$(dirname "$0")"

# os/architecture, in Go's names
targets="
linux/amd64
linux/arm64
linux/arm
windows/amd64
windows/arm64
darwin/amd64
darwin/arm64
"

rm -rf bin
for target in $targets; do
    GOOS="${target%/*}" GOARCH="${target#*/}" sh build.sh
done

# checksums, with paths relative to bin/
(cd bin && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS)
echo "checksums in bin/SHA256SUMS"

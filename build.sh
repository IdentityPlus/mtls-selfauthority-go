#!/bin/sh
# Builds the selfauthority CLI as a static binary (pure Go, no C library: it runs on any
# distribution and version of the operating system) into bin/<architecture>/<os>/.
#
# Cross-compile with GOOS and GOARCH (Go's names), for example:
#   GOOS=linux   GOARCH=arm64 sh build.sh     ->  bin/arm64/linux/selfauthority
#   GOOS=windows GOARCH=amd64 sh build.sh     ->  bin/x86_64/windows/selfauthority.exe
#   GOOS=darwin  GOARCH=arm64 sh build.sh     ->  bin/arm64/macos/selfauthority
set -e
cd "$(dirname "$0")"

# folder names: the usual names where Go's differ
case "$(go env GOARCH)" in
    amd64) arch="x86_64" ;;
    386)   arch="x86" ;;
    arm)   arch="arm32" ;;   # Go's "arm" is 32-bit ARM; 64-bit is arm64
    *)     arch="$(go env GOARCH)" ;;
esac
case "$(go env GOOS)" in
    darwin) os="macos" ;;
    *)      os="$(go env GOOS)" ;;
esac

target="bin/$arch/$os"
binary="selfauthority$(go env GOEXE)"   # .exe on Windows
mkdir -p "$target"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$target/$binary" ./cmd/selfauthority
echo "built $target/$binary"

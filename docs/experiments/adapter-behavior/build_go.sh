#!/usr/bin/env bash
# Build one program several ways for linux/amd64. Usage: build_go.sh OUT_DIR
set -eu
O="$1"; rm -rf "$O/src" "$O/bin"; mkdir -p "$O/src/dep" "$O/src/app" "$O/bin"
printf 'module example.com/dep\n\ngo 1.27\n' > "$O/src/dep/go.mod"
printf 'package dep\n\nfunc N() int { return 1 }\n' > "$O/src/dep/dep.go"
printf 'module example.com/app\n\ngo 1.27\n\nrequire example.com/dep v1.2.3\n\nreplace example.com/dep => ../dep\n' > "$O/src/app/go.mod"
printf 'package main\n\nimport "example.com/dep"\n\nvar version string\n\nfunc main() { println(dep.N(), version) }\n' > "$O/src/app/main.go"
cd "$O/src/app"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFLAGS= GOPROXY=off GOTOOLCHAIN=local
b() { name="$1"; shift; go build -o "$O/bin/$name" "$@" .; }
b novcs
g() { git -c user.name=probe -c user.email=probe@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
g init -q && g add . && g commit -qm one
b untagged
b buildvcs-off -buildvcs=false
g tag v1.4.0
b tagged
echo "// edit" >> main.go
b tagged-dirty
g checkout -q main.go
b ldflags -buildvcs=false -ldflags "-X main.version=9.9.9"
b stripped -buildvcs=false -trimpath -ldflags "-s -w"

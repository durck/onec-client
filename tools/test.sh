#!/bin/sh
set -eu
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$task_root/go-onec"
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  printf 'Unformatted Go files:\n%s\n' "$unformatted" >&2
  exit 1
fi
go test ./...
go vet ./...
go build ./...
go build -trimpath -buildvcs=false -o bin/onec ./cmd/onec

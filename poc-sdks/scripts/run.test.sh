#!/usr/bin/env bash
# Copyright 2026 The Paztport Authors
# SPDX-License-Identifier: Apache-2.0
#
# Tests for the ./run front door: usage, the missing-prerequisite path, and a clean clone that passes
# ./run test (which proves the file: links resolve with nothing pre-installed). Runs no Docker and no
# model. The clean-clone case installs and runs every suite, so it takes minutes.
set -uo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
failures=0

check() { # name, then a command that succeeds when the case passes
  local name="$1"; shift
  if "$@"; then echo "ok   - $name"; else echo "FAIL - $name"; failures=$((failures + 1)); fi
}

help_lists_subcommands() {
  local out
  out="$("$repo/run" --help)" || return 1
  for word in java-mesh agents-mcp req-to-deploy envoy-gateway "envoy-gateway measure" test "test --container" bench "macOS and Linux; on Windows use WSL"; do
    grep -qF "$word" <<<"$out" || return 1
  done
}

# basic_tools [tool...]: prints a new directory holding everything ./run needs before it checks for node or mvn,
# and the named tools, and nothing else, so with it as PATH node is genuinely absent, and mvn too unless one is
# faked.
basic_tools() {
  local bin tool found
  bin="$(mktemp -d)"
  for tool in bash env dirname uname sort head sed grep awk cut tr cat printf "$@"; do
    found="$(command -v "$tool" 2>/dev/null)" && [ -x "$found" ] && ln -s "$found" "$bin/$tool"
  done
  echo "$bin"
}

# missing_stops_early [-with <tools>] <tool> <arguments> [mvn -v text]: with only the basic tools on PATH, the
# tools after -with too (split on spaces), and an mvn that prints the given text if one is given, ./run with
# <arguments> (split on spaces) prints one 'missing: <tool>' line and exits 1.
missing_stops_early() {
  local bin out status args with=()
  if [ "$1" = -with ]; then read -ra with <<<"$2"; shift 2; fi
  read -ra args <<<"$2"
  # The guarded expansion: an empty array under set -u is an error in bash before 4.4, which macOS ships.
  bin="$(basic_tools ${with[@]+"${with[@]}"})"
  if [ $# -ge 3 ]; then
    printf '%s\n' "$3" >"$bin/mvn-v.txt"
    printf '#!%s\ncat "%s"\n' "$bin/bash" "$bin/mvn-v.txt" >"$bin/mvn"
    chmod +x "$bin/mvn"
  fi
  out="$(PATH="$bin" "$bin/bash" "$repo/run" "${args[@]}" 2>&1)"; status=$?
  rm -rf "$bin"
  [ "$status" -eq 1 ] && grep -q "^missing: $1 " <<<"$out" && [ "$(wc -l <<<"$out")" -eq 1 ]
}

# help_after <command>: with only the basic tools on PATH, ./run <command> -h (the command split on spaces) prints
# the usage and exits 0, so it stops before the command checks for anything.
help_after() {
  local bin out status args
  read -ra args <<<"$1"
  bin="$(basic_tools)"
  out="$(PATH="$bin" "$bin/bash" "$repo/run" "${args[@]}" -h 2>&1)"; status=$?
  rm -rf "$bin"
  [ "$status" -eq 0 ] && grep -q "^Usage: " <<<"$out"
}

# envoy_missing [-measure] <tool> [fake kubectl version text [fake helm version text]]: with fake mvn (Java 25),
# docker, go, kind and, when the texts are given, kubectl and helm, that pass their checks, ./run envoy-gateway (or
# ./run envoy-gateway measure) prints one 'missing: <tool>' line and exits 1: the earlier checks pass, and the later
# ones are not reached.
envoy_missing() {
  local bin out status args=(envoy-gateway)
  if [ "$1" = -measure ]; then args+=(measure); shift; fi
  bin="$(basic_tools)"
  printf '#!%s\necho "Java version: 25.0.1, vendor: Test, runtime: /nonexistent"\n' "$bin/bash" >"$bin/mvn"
  printf '#!%s\nexit 0\n' "$bin/bash" >"$bin/docker"
  printf '#!%s\necho "go version go99.0 linux/amd64"\n' "$bin/bash" >"$bin/go"
  chmod +x "$bin/mvn" "$bin/docker" "$bin/go"
  if [ "$1" != kind ]; then
    printf '#!%s\necho "kind v0.33.0 go1.27.0 linux/amd64"\n' "$bin/bash" >"$bin/kind"
    chmod +x "$bin/kind"
  fi
  if [ $# -ge 2 ]; then
    printf '#!%s\necho "%s"\n' "$bin/bash" "$2" >"$bin/kubectl"
    chmod +x "$bin/kubectl"
  fi
  if [ $# -ge 3 ]; then
    printf '#!%s\necho "%s"\n' "$bin/bash" "$3" >"$bin/helm"
    chmod +x "$bin/helm"
  fi
  out="$(PATH="$bin" "$bin/bash" "$repo/run" "${args[@]}" 2>&1)"; status=$?
  rm -rf "$bin"
  [ "$status" -eq 1 ] && grep -q "^missing: $1 " <<<"$out" && [ "$(wc -l <<<"$out")" -eq 1 ]
}

# material_refuses <phrase> <arguments...>: material.sh run with HOME set to a scratch directory holding a marker
# file, and the arguments (the word @HOME@ standing for that directory), exits non-zero, says <phrase>, and leaves the
# marker and the directory 'taken' alone. Asserting the phrase makes the case fail when the guard is missing, whether
# or not the jars are built, since a missing jar also exits non-zero without deleting anything.
material_refuses() {
  local work status out phrase="$1" args=() arg ok=0
  shift
  work="$(mktemp -d)"
  mkdir "$work/taken" "$work/home"
  touch "$work/taken/keep" "$work/home/keep"
  for arg in "$@"; do args+=("${arg//@HOME@/$work/home}"); done
  out="$(cd "$work" && HOME="$work/home" "$repo/poc-demos/envoy-gateway/material.sh" "${args[@]}" 2>&1)"; status=$?
  [ "$status" -ne 0 ] && grep -qF -- "$phrase" <<<"$out" && [ -e "$work/taken/keep" ] && [ -e "$work/home/keep" ] || ok=1
  rm -rf "$work"
  return "$ok"
}

# material_refuses_empty: material.sh refuses an empty directory name, with or without --fresh.
material_refuses_empty() {
  material_refuses 'is empty' '' && material_refuses 'is empty' --fresh ''
}

# measure_reuse_refused: with only the basic tools on PATH, ./run envoy-gateway measure --reuse exits 2 before it
# checks for anything, naming measure.sh --reuse, which runs on a kept cluster.
measure_reuse_refused() {
  local bin out status
  bin="$(basic_tools)"
  out="$(PATH="$bin" "$bin/bash" "$repo/run" envoy-gateway measure --reuse load 2>&1)"; status=$?
  rm -rf "$bin"
  [ "$status" -eq 2 ] && grep -qF "measure.sh --reuse" <<<"$out" && [ "$(wc -l <<<"$out")" -eq 1 ]
}

# test_bogus_option: ./run test --bogus exits 2 with the usage, before it checks for anything.
test_bogus_option() {
  local bin out status
  bin="$(basic_tools)"
  out="$(PATH="$bin" "$bin/bash" "$repo/run" test --bogus 2>&1)"; status=$?
  rm -rf "$bin"
  [ "$status" -eq 2 ] && grep -q "^Usage: " <<<"$out"
}

# container_without_docker: with no docker on PATH, ./run test --container prints one 'missing: docker' line and
# exits 1.
container_without_docker() {
  local bin out status
  bin="$(basic_tools git)"
  out="$(PATH="$bin" "$bin/bash" "$repo/run" test --container 2>&1)"; status=$?
  rm -rf "$bin"
  [ "$status" -eq 1 ] && grep -q "^missing: docker " <<<"$out" && [ "$(wc -l <<<"$out")" -eq 1 ]
}

# container_outside_clone: run from a copy that is not a git clone, with a fake docker that passes its checks and
# records any other call, ./run test --container prints one 'missing: a git clone' line, exits 1 and builds nothing.
container_outside_clone() {
  local work bin out status
  work="$(mktemp -d)"
  bin="$(basic_tools git)"
  cp "$repo/run" "$work/run"
  printf '#!%s\n[ "$1" = info ] || echo "$@" >>"%s/docker-calls"\nexit 0\n' "$bin/bash" "$work" >"$bin/docker"
  chmod +x "$bin/docker"
  out="$(cd "$work" && GIT_CEILING_DIRECTORIES="$(dirname "$work")" PATH="$bin" "$bin/bash" ./run test --container 2>&1)"; status=$?
  [ "$status" -eq 1 ] && grep -q "^missing: a git clone " <<<"$out" && [ "$(wc -l <<<"$out")" -eq 1 ] && [ ! -e "$work/docker-calls" ]
  status=$?
  rm -rf "$work" "$bin"
  return "$status"
}

# container_streams_what_git_lists: run from a new repository holding a copy of `run`, with a fake docker whose
# run lists the tar stream it is given, ./run test --container streams the tracked and the untracked files, and
# leaves out an untracked nested repository's contents, a file .gitignore names and a tracked file deleted on disk.
# A name with a space arrives whole.
container_streams_what_git_lists() {
  local work bin repo_dir listing status=0
  work="$(mktemp -d)"
  bin="$(basic_tools git tar)"
  repo_dir="$work/repo"
  listing="$work/listing"
  mkdir -p "$repo_dir/poc-sdks/scripts"
  cp "$repo/run" "$repo_dir/run"
  : >"$repo_dir/poc-sdks/scripts/test.Dockerfile"
  printf 'ignored.key\n' >"$repo_dir/.gitignore"
  echo tracked >"$repo_dir/tracked.txt"
  echo gone >"$repo_dir/gone.txt"
  echo spaced >"$repo_dir/with space.txt"
  (cd "$repo_dir" && git init -q && git add -A &&
    git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -qm fixture) || status=1
  rm "$repo_dir/gone.txt"
  echo key >"$repo_dir/ignored.key"
  (cd "$repo_dir" && git init -q nested) || status=1
  echo nested >"$repo_dir/nested/file.txt"
  echo key >"$repo_dir/nested/ignored.key"
  printf '#!%s\ncase "$1" in\n  run) tar -tf - >"%s" ;;\nesac\nexit 0\n' "$bin/bash" "$listing" >"$bin/docker"
  chmod +x "$bin/docker"
  (cd "$repo_dir" && PATH="$bin" "$bin/bash" ./run test --container >/dev/null 2>&1) || status=1
  [ "$status" -eq 0 ] && [ -s "$listing" ] &&
    grep -qx 'with space.txt' "$listing" && grep -qx 'tracked.txt' "$listing" && grep -qx 'run' "$listing" &&
    ! grep -q '^nested/.' "$listing" && ! grep -q 'ignored\.key' "$listing" && ! grep -qx 'gone.txt' "$listing" ||
    status=1
  rm -rf "$work" "$bin"
  return "$status"
}

no_argument_prints_usage() {
  "$repo/run" | grep -q "Usage"
}

clean_clone_passes_run_test() {
  local work status
  work="$(mktemp -d)"
  git clone --quiet "$repo" "$work/paztport" || { rm -rf "$work"; return 1; }
  (cd "$work/paztport" && ./run test)
  status=$?
  rm -rf "$work"
  return "$status"
}

check "--help lists the subcommands and platforms" help_lists_subcommands
check "no argument prints usage" no_argument_prints_usage
check "test -h prints usage" help_after test
check "test --bogus exits 2 with the usage" test_bogus_option
check "test --container without docker prints one 'missing: docker' line and exits 1" container_without_docker
check "test --container outside a git clone prints one 'missing: a git clone' line and builds nothing" container_outside_clone
check "test --container streams what git lists: no nested repository's contents, ignored or deleted files" \
  container_streams_what_git_lists
check "java-mesh -h prints usage" help_after java-mesh
check "agents-mcp -h prints usage" help_after agents-mcp
check "req-to-deploy -h prints usage" help_after req-to-deploy
check "a PATH without node prints one 'missing: node' line and exits 1" missing_stops_early node agents-mcp
check "bench without mvn prints one 'missing: mvn' line and exits 1" missing_stops_early mvn bench
check "bench -h goes to bench, which without mvn prints one 'missing: mvn' line" missing_stops_early mvn "bench -h"
check "test without unzip prints one 'missing: unzip' line and exits 1" missing_stops_early unzip test
# The jar check's unzip is checked first, so this case has one.
check "test without go prints one 'missing: go' line and exits 1" missing_stops_early -with unzip go test
# The Go SDK's and the processor's checks need staticcheck; unzip and go are checked before it, so this case has both.
check "test without staticcheck prints one 'missing: staticcheck' line and exits 1" \
  missing_stops_early -with "unzip go" staticcheck test
check "bench with no java at Maven's JDK prints one 'missing: java' line and exits 1" \
  missing_stops_early java bench "Java version: 25.0.1, vendor: Test, runtime: /nonexistent"
check "envoy-gateway -h prints usage" help_after envoy-gateway
check "envoy-gateway without kind prints one 'missing: kind' line and exits 1" envoy_missing kind
check "envoy-gateway with a kubectl below 1.36 prints one 'missing: kubectl' line and exits 1" \
  envoy_missing kubectl "Client Version: v1.35.9"
check "envoy-gateway measure -h prints usage" help_after "envoy-gateway measure"
check "envoy-gateway measure without python3 prints one 'missing: python3' line and exits 1" \
  envoy_missing -measure python3 "Client Version: v1.36.0" "v4.3.0"
check "envoy-gateway measure --reuse is refused, pointing at measure.sh --reuse" measure_reuse_refused
check "material.sh will not write over an existing directory" material_refuses "exists; the cluster's keys" taken
check "material.sh will not take an empty directory name, with or without --fresh" material_refuses_empty
check "material.sh --fresh will not delete /" material_refuses "will not delete" --fresh /
check "material.sh --fresh will not delete \$HOME" material_refuses "will not delete" --fresh @HOME@
check "material.sh --fresh will not delete a parent of \$HOME" material_refuses "will not delete" --fresh @HOME@/..
check "a clean clone passes ./run test" clean_clone_passes_run_test

[ "$failures" -eq 0 ] || { echo "$failures failed"; exit 1; }
echo "all passed"

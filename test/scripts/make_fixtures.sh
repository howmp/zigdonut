#!/usr/bin/env bash
# Build the .NET fixtures used by the generator and Windows E2E tests.
#
# Usage: test/scripts/make_fixtures.sh [output-dir]
#
# Exits 0 when no C# compiler is available (the caller should print SKIP), but
# exits non-zero when a compiler exists and a required fixture fails to build.
set -u

out="${1:-zig-cache/test/fixtures/dotnet}"
mkdir -p "$out"

here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../fixtures/dotnet"

compiler=""
if command -v mcs >/dev/null 2>&1; then
    compiler="mcs"
elif command -v csc >/dev/null 2>&1; then
    compiler="csc"
fi

if [ -z "$compiler" ]; then
    echo "SKIP: neither mcs nor csc found; .NET fixtures not built"
    exit 0
fi

echo "using $compiler"

compile() {
    if ! "$compiler" -nologo "$@" >"$out/compile.log" 2>&1; then
        echo "FAIL: $compiler $*" >&2
        cat "$out/compile.log" >&2
        exit 1
    fi
}

compile -out:"$out/hello_args.exe" "$src/hello_args.cs"
compile -platform:x64 -out:"$out/hello_args_x64.exe" "$src/hello_args.cs"
compile -out:"$out/hello_none.exe" "$src/hello_none.cs"
compile -target:library -out:"$out/lib_static.dll" "$src/lib_static.cs"
compile -out:"$out/runtime_info.exe" "$src/runtime_info.cs"

# Optional .NET 2.0 profile. Missing reference assemblies are not fatal.
if "$compiler" -nologo -sdk:2 -out:"$out/runtime2.exe" "$src/runtime_info.cs" >"$out/compile-v2.log" 2>&1; then
    echo "runtime2.exe built"
else
    echo "SKIP: -sdk:2 compile failed (no .NET 2.0 profile)"
    rm -f "$out/runtime2.exe"
fi

{
    echo "hello_args.exe"
    echo "hello_args_x64.exe"
    echo "hello_none.exe"
    echo "lib_static.dll"
    echo "runtime_info.exe"
    [ -f "$out/runtime2.exe" ] && echo "runtime2.exe"
} >"$out/manifest.txt"

echo "fixtures in $out"

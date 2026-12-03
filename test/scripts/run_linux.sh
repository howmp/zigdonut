#!/usr/bin/env bash
# Linux end-to-end tests driven by `zig build test-gen` / `test-elf`.
#
# Usage: run_linux.sh <gen|elf> <zigdonut> <inspect_sc> <elfscloader> <test_elf> <root> <outdir>
set -uo pipefail

if [ "$#" -ne 7 ]; then
    echo "usage: $0 <gen|elf> <zigdonut> <inspect_sc> <elfscloader> <test_elf> <root> <outdir>" >&2
    exit 2
fi

mode="$1"
gen="$2"
inspect="$3"
elfscloader="$4"
test_elf="$5"
root="$6"
out="$7"

mkdir -p "$out" "$out/logs"
cd "$root" || exit 1

last_log=""

fail() {
    echo "FAIL: $*" >&2
    if [ -n "$last_log" ] && [ -f "$last_log" ]; then
        echo "---- $last_log" >&2
        tail -n 60 "$last_log" >&2 || true
    fi
    exit 1
}

skip() {
    echo "SKIP: $*"
}

pass() {
    echo "PASS: $*"
}

run_case() {
    local name="$1"
    shift
    last_log="$out/logs/$name.log"
    if ! "$@" >"$last_log" 2>&1; then
        fail "$name"
    fi
    pass "$name"
}

run_case_expect() {
    local want="$1"
    local name="$2"
    shift 2
    last_log="$out/logs/$name.log"
    "$@" >"$last_log" 2>&1
    local got=$?
    if [ "$got" -ne "$want" ]; then
        fail "$name (exit $got, want $want)"
    fi
    pass "$name"
}

assert_file() {
    [ -f "$1" ] || fail "missing file: $1"
}

assert_no_file() {
    [ ! -e "$1" ] || fail "unexpected file: $1"
}

assert_grep() {
    grep -Fq -- "$2" "$1" || fail "missing '$2' in $1"
}

assert_same() {
    cmp -s "$1" "$2" || fail "files differ: $1 $2"
}

if command -v zig >/dev/null 2>&1; then
    zig_version="$(zig version)"
    case "$zig_version" in
        0.13.*) ;;
        *) fail "requires Zig 0.13.x, got $zig_version" ;;
    esac
fi

check_artifacts() {
    for f in \
        zig-out/bin/dotnetdebug32.exe \
        zig-out/bin/dotnetdebug64.exe \
        zig-out/bin/pedebug32.exe \
        zig-out/bin/pedebug64.exe \
        zig-out/bin/elfdebug \
        zig-out/bin/elfscloader \
        zig-out/bin/test_elf \
        zig-out/bin/zigdonut \
        src/bin/dotnetloader32.sc \
        src/bin/dotnetloader64.sc \
        src/bin/dotnetloaderarm64.sc \
        src/bin/peloader32.sc \
        src/bin/peloader64.sc \
        src/bin/peloaderarm64.sc \
        src/bin/elfloader64.sc; do
        [ -s "$f" ] || fail "missing or empty artifact: $f"
    done
}

check_dotnet_envelopes() {
    local hello="$1"
    local fixtures="$2"
    local asm_len
    asm_len=$(stat -c%s "$hello")

    run_case gen-dotnet64 "$gen" "$hello" "$out/dotnet64.sc"
    run_case inspect-dotnet64 "$inspect" "$out/dotnet64.sc" \
        --expect-kind pe --expect-type 2 --expect-runtime v4.0.30319 \
        --expect-args-len 0 --expect-asm-len "$asm_len" \
        --loader-file src/bin/dotnetloader64.sc --raw-out "$out/dotnet64.raw"
    assert_grep "$out/logs/inspect-dotnet64.log" "blob magic=314e4c44"

    run_case gen-dotnet32 "$gen" -a x86 "$hello" "$out/dotnet32.sc"
    run_case inspect-dotnet32 "$inspect" "$out/dotnet32.sc" \
        --expect-kind pe --expect-type 2 --expect-args-len 0 \
        --loader-file src/bin/dotnetloader32.sc
    assert_grep "$out/logs/inspect-dotnet32.log" "arch=x86"

    if [ -f "$fixtures/hello_args_x64.exe" ]; then
        run_case gen-dotnet-pe32plus "$gen" -a x64 "$fixtures/hello_args_x64.exe" "$out/dotnet_pe32plus.sc"
        run_case inspect-dotnet-pe32plus "$inspect" "$out/dotnet_pe32plus.sc" \
            --expect-kind pe --expect-type 2 --loader-file src/bin/dotnetloader64.sc
        assert_grep "$out/logs/inspect-dotnet-pe32plus.log" "arch=x64"
    else
        skip "PE32+ .NET fixture unavailable"
    fi

    run_case gen-dotnet-args "$gen" -p "a b" "$hello" "$out/dotnet_args.sc"
    run_case inspect-dotnet-args "$inspect" "$out/dotnet_args.sc" \
        --expect-type 2 --expect-args-len 3 \
        --loader-file src/bin/dotnetloader64.sc

    run_case gen-dotnet-noargs "$gen" "$fixtures/hello_none.exe" "$out/dotnet_noargs.sc"
    run_case inspect-dotnet-noargs "$inspect" "$out/dotnet_noargs.sc" \
        --expect-type 2 --expect-args-len 0

    run_case gen-dotnet-dll "$gen" -c Demo.Lib -m Run -p "x y" "$fixtures/lib_static.dll" "$out/dotnet_dll.sc"
    run_case inspect-dotnet-dll "$inspect" "$out/dotnet_dll.sc" \
        --expect-type 1 --expect-class Demo.Lib --expect-method Run \
        --expect-args-len 3 --loader-file src/bin/dotnetloader64.sc

    run_case gen-dotnet-domain "$gen" -d demo "$hello" "$out/dotnet_domain.sc"
    run_case inspect-dotnet-domain "$inspect" "$out/dotnet_domain.sc" \
        --expect-type 2 --expect-domain demo

    run_case gen-dotnet-runtime "$gen" -r v2.0.50727 "$hello" "$out/dotnet_runtime.sc"
    run_case inspect-dotnet-runtime "$inspect" "$out/dotnet_runtime.sc" \
        --expect-runtime v2.0.50727

    # -w is ignored for .NET assemblies.
    run_case gen-dotnet-wipe "$gen" -w "$hello" "$out/dotnet_wipe.sc"
    run_case inspect-dotnet-wipe "$inspect" "$out/dotnet_wipe.sc" --expect-wipe 0

    run_case_expect 1 gen-dotnet-dll-missing-class "$gen" "$fixtures/lib_static.dll" "$out/dotnet_bad.sc"
    assert_no_file "$out/dotnet_bad.sc"

    if command -v python3 >/dev/null 2>&1; then
        run_case make-mixed python3 test/tools/mutate_mixed.py "$hello" "$out/mixed.exe"
        run_case_expect 3 gen-mixed "$gen" "$out/mixed.exe" "$out/mixed.sc"
        assert_no_file "$out/mixed.sc"
        if [ -f "$fixtures/hello_args_x64.exe" ]; then
            run_case make-arm64-dotnet python3 test/tools/mutate_pe_machine.py \
                "$fixtures/hello_args_x64.exe" "$out/arm64_dotnet.exe" 0xaa64
            run_case gen-arm64-dotnet "$gen" "$out/arm64_dotnet.exe" "$out/arm64_dotnet.sc"
            run_case inspect-arm64-dotnet "$inspect" "$out/arm64_dotnet.sc" \
                --expect-kind pe --expect-arch arm64 --expect-type 2 \
                --loader-file src/bin/dotnetloaderarm64.sc
        else
            skip "ARM64 .NET fixture unavailable"
        fi

        local long_args
        long_args=$(python3 -c 'print("b" * 8100, end="")')
        run_case gen-dotnet-args-max "$gen" -p "$long_args" "$hello" "$out/dotnet_args_max.sc"
        run_case inspect-dotnet-args-max "$inspect" "$out/dotnet_args_max.sc" --expect-args-len 8100

        local name255 name256
        name255=$(python3 -c 'print("v" * 255, end="")')
        name256=$(python3 -c 'print("v" * 256, end="")')
        run_case gen-dotnet-name255 "$gen" -r "$name255" "$hello" "$out/dotnet_name255.sc"
        run_case inspect-dotnet-name255 "$inspect" "$out/dotnet_name255.sc" --expect-runtime "$name255"
        run_case_expect 4 gen-dotnet-name256 "$gen" -r "$name256" "$hello" "$out/dotnet_name256.sc"
        assert_no_file "$out/dotnet_name256.sc"
    else
        skip "python3 unavailable; mixed-mode and long-argument cases"
    fi
}

if [ "$mode" = "gen" ]; then
    check_artifacts

    # --- PE branches -----------------------------------------------------
    run_case gen-pe64 "$gen" testdata/rusthello64.exe "$out/pe64.sc"
    run_case inspect-pe64 "$inspect" "$out/pe64.sc" --expect-kind pe --expect-wipe 0 \
        --loader-file src/bin/peloader64.sc --raw-out "$out/pe64.raw"
    assert_same "$out/pe64.raw" testdata/rusthello64.exe

    run_case gen-pe32 "$gen" testdata/rusthello32.exe "$out/pe32.sc"
    run_case inspect-pe32 "$inspect" "$out/pe32.sc" --expect-kind pe --expect-wipe 0 \
        --loader-file src/bin/peloader32.sc --raw-out "$out/pe32.raw"
    assert_same "$out/pe32.raw" testdata/rusthello32.exe

    run_case gen-pe64-w "$gen" -w testdata/rusthello64.exe "$out/pe64_w.sc"
    run_case inspect-pe64-w "$inspect" "$out/pe64_w.sc" --expect-kind pe --expect-wipe 1 \
        --loader-file src/bin/peloader64.sc --raw-out "$out/pe64_w.raw"
    assert_same "$out/pe64_w.raw" testdata/rusthello64.exe

    # --- ELF branch ------------------------------------------------------
    run_case gen-elf "$gen" "$test_elf" "$out/test_elf.sc"
    run_case inspect-elf "$inspect" "$out/test_elf.sc" --expect-kind elf \
        --loader-file src/bin/elfloader64.sc --raw-out "$out/test_elf.raw"
    assert_same "$out/test_elf.raw" "$test_elf"
    assert_grep "$out/logs/inspect-elf.log" "elf class=2"

    cp "$test_elf" "$out/incompressible.elf" || fail "copy incompressible fixture"
    head -c 1048576 /dev/urandom >>"$out/incompressible.elf"
    run_case_expect 5 gen-incompressible "$gen" "$out/incompressible.elf" "$out/incompressible.sc"
    assert_no_file "$out/incompressible.sc"

    # --- CLI and error paths --------------------------------------------
    run_case gen-help "$gen" -h
    assert_grep "$out/logs/gen-help.log" "usage:"
    run_case_expect 1 gen-bad-arch "$gen" -a arm testdata/rusthello64.exe "$out/bad_arch.sc"
    assert_no_file "$out/bad_arch.sc"
    run_case_expect 2 gen-missing "$gen" "$out/does-not-exist.exe" "$out/missing.sc"
    assert_no_file "$out/missing.sc"

    head -c 128 /dev/urandom >"$out/random.bin"
    run_case_expect 3 gen-random "$gen" "$out/random.bin" "$out/random.sc"
    assert_no_file "$out/random.sc"

    if command -v python3 >/dev/null 2>&1; then
        run_case make-fake-elf python3 test/tools/make_fake_elf.py "$out"
        run_case_expect 3 gen-et-exec "$gen" "$out/et_exec.bin" "$out/et_exec.sc"
        assert_no_file "$out/et_exec.sc"
        run_case_expect 3 gen-em386 "$gen" "$out/em386.bin" "$out/em386.sc"
        assert_no_file "$out/em386.sc"
        run_case_expect 3 gen-elf32 "$gen" "$out/elf32.bin" "$out/elf32.sc"
        assert_no_file "$out/elf32.sc"

        run_case build-arm64-pe zig cc -target aarch64-windows-gnu -O2 \
            -o "$out/arm64.exe" testdata/pe/hello_arm64.c
        run_case gen-arm64 "$gen" "$out/arm64.exe" "$out/arm64.sc"
        run_case inspect-arm64 "$inspect" "$out/arm64.sc" \
            --expect-kind pe --expect-arch arm64 \
            --loader-file src/bin/peloaderarm64.sc --raw-out "$out/arm64.raw"
        assert_same "$out/arm64.raw" "$out/arm64.exe"

        long_args=$(python3 -c 'print("a" * 8101, end="")')
        run_case_expect 1 gen-args-too-long "$gen" -p "$long_args" testdata/rusthello64.exe "$out/long.sc"
        assert_no_file "$out/long.sc"
    else
        skip "python3 unavailable; ET_EXEC and long-argument cases"
    fi

    # --- .NET branches ---------------------------------------------------
    fixtures="$out/fixtures/dotnet"
    if command -v mcs >/dev/null 2>&1 || command -v csc >/dev/null 2>&1; then
        run_case make-fixtures "$root/test/scripts/make_fixtures.sh" "$fixtures"
        if [ -f "$fixtures/hello_args.exe" ] && [ -f "$fixtures/hello_none.exe" ] && [ -f "$fixtures/lib_static.dll" ]; then
            check_dotnet_envelopes "$fixtures/hello_args.exe" "$fixtures"
        else
            skip ".NET fixtures unavailable (compilation failed)"
        fi
    else
        skip ".NET fixtures unavailable (no mcs/csc)"
    fi
elif [ "$mode" = "elf" ]; then
    check_artifacts
    run_case gen-elf "$gen" "$test_elf" "$out/test_elf.sc"
    run_case inspect-elf "$inspect" "$out/test_elf.sc" --expect-kind elf \
        --loader-file src/bin/elfloader64.sc --raw-out "$out/test_elf.raw"
    assert_same "$out/test_elf.raw" "$test_elf"

    elf_out="$out/elf_output.txt"
    rm -f "$elf_out"
    run_case elf-run "$elfscloader" "$out/test_elf.sc" "$elf_out" myarg1 myarg2

    # The loader double-forks, so elfscloader returns before the grandchild
    # has written the output. Wait for the last expected line.
    ready=0
    for _ in $(seq 1 300); do
        if [ -f "$elf_out" ] && grep -Fq "auxv: AT_NULL" "$elf_out"; then
            ready=1
            break
        fi
        sleep 0.1
    done
    [ "$ready" -eq 1 ] || fail "ELF test produced no complete output: $elf_out"

    while IFS= read -r line; do
        [ -n "$line" ] || continue
        grep -Fq -- "$line" "$elf_out" || fail "ELF output is missing: $line"
    done <test/expected/elf_test_elf.txt

    many_out="$out/elf_many_args.txt"
    rm -f "$many_out"
    many_args=()
    for _ in {1..600}; do many_args+=(a); done
    run_case elf-run-many "$elfscloader" "$out/test_elf.sc" "$many_out" "${many_args[@]}"
    ready=0
    for _ in $(seq 1 300); do
        if [ -f "$many_out" ] && grep -Fq "argc = 600" "$many_out" && grep -Fq "auxv: AT_NULL" "$many_out"; then
            ready=1
            break
        fi
        sleep 0.1
    done
    [ "$ready" -eq 1 ] || fail "ELF loader rejected 600 arguments: $many_out"
    pass elf-many-args

    sleep 0.2
    zombies=$(ps -eo stat=,comm= | awk '$1 ~ /^Z/ && $2 == "test_elf" {print $0}')
    [ -z "$zombies" ] || fail "zombie test_elf process: $zombies"
    pass elf-output
else
    echo "unknown mode: $mode" >&2
    exit 2
fi

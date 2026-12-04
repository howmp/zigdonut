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

assert_line_count() {
    local want="$1"
    local text="$2"
    local file="$3"
    local got
    got=$(grep -Fc -- "$text" "$file" || true)
    [ "$got" -eq "$want" ] || fail "expected $want lines containing '$text' in $file, got $got"
}

assert_same() {
    cmp -s "$1" "$2" || fail "files differ: $1 $2"
}

assert_differs() {
    if cmp -s "$1" "$2"; then
        fail "files unexpectedly match: $1 $2"
    fi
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
        zig-out/bin/elfdebug-x86 \
        zig-out/bin/elfdebug-arm64 \
        zig-out/bin/elfdebug-riscv64 \
        zig-out/bin/elfscloader \
        zig-out/bin/elfscloader-x86 \
        zig-out/bin/elfscloader-arm64 \
        zig-out/bin/elfscloader-riscv64 \
        zig-out/bin/test_elf \
        zig-out/bin/test_elf-x86 \
        zig-out/bin/test_elf-arm64 \
        zig-out/bin/test_elf-riscv64 \
        zig-out/bin/zigdonut \
        zig-out/bin/zigdonut-32 \
        zig-out/bin/zigdonut-arm64 \
        zig-out/bin/zigdonut-riscv64 \
        src/bin/dotnetloader_x86.sc \
        src/bin/dotnetloader_x64.sc \
        src/bin/dotnetloader_arm64.sc \
        src/bin/peloader_x86.sc \
        src/bin/peloader_x64.sc \
        src/bin/peloader_arm64.sc \
        src/bin/elfloader_x64.sc \
        src/bin/elfloader_x86.sc \
        src/bin/elfloader_arm64.sc \
        src/bin/elfloader_riscv64.sc; do
        [ -s "$f" ] || fail "missing or empty artifact: $f"
    done
}

check_cross_elf_envelopes() {
    run_case gen-elf-x86 "$gen" zig-out/bin/test_elf-x86 "$out/test_elf-x86.sc"
    run_case inspect-elf-x86 "$inspect" "$out/test_elf-x86.sc" \
        --expect-kind elf --expect-arch x86 \
        --loader-file src/bin/elfloader_x86.sc --raw-out "$out/test_elf-x86.raw"
    assert_same "$out/test_elf-x86.raw" zig-out/bin/test_elf-x86

    run_case gen-elf-arm64 "$gen" zig-out/bin/test_elf-arm64 "$out/test_elf-arm64.sc"
    run_case inspect-elf-arm64 "$inspect" "$out/test_elf-arm64.sc" \
        --expect-kind elf --expect-arch arm64 \
        --loader-file src/bin/elfloader_arm64.sc --raw-out "$out/test_elf-arm64.raw" \
        --loader-source-out "$out/test_elf-arm64.source" \
        --loader-out "$out/test_elf-arm64.loader"
    assert_same "$out/test_elf-arm64.raw" zig-out/bin/test_elf-arm64
    assert_differs "$out/test_elf-arm64.loader" "$out/test_elf-arm64.source"
    assert_grep "$out/logs/gen-elf-arm64.log" "blocks="

    run_case gen-elf-riscv64 "$gen" zig-out/bin/test_elf-riscv64 "$out/test_elf-riscv64.sc"
    run_case inspect-elf-riscv64 "$inspect" "$out/test_elf-riscv64.sc" \
        --expect-kind elf --expect-arch riscv64 \
        --loader-file src/bin/elfloader_riscv64.sc --raw-out "$out/test_elf-riscv64.raw" \
        --loader-source-out "$out/test_elf-riscv64.source" \
        --loader-out "$out/test_elf-riscv64.loader"
    assert_same "$out/test_elf-riscv64.raw" zig-out/bin/test_elf-riscv64
    assert_differs "$out/test_elf-riscv64.loader" "$out/test_elf-riscv64.source"
    assert_grep "$out/logs/gen-elf-riscv64.log" "blocks="
}

check_cross_generators() {
    for arch in x86 arm64 riscv64; do
        local generator
        case "$arch" in
            x86) generator="zig-out/bin/zigdonut-32" ;;
            *) generator="zig-out/bin/zigdonut-$arch" ;;
        esac
        local fixture="zig-out/bin/test_elf-$arch"
        local generated="$out/test_elf-$arch-native.sc"
        local qemu
        case "$arch" in
            x86) qemu="qemu-i386" ;;
            *) qemu="qemu-$arch" ;;
        esac
        case "$(uname -m):$arch" in
            i386:x86|i486:x86|i586:x86|i686:x86)
                run_case "gen-elf-$arch-generator" "$generator" "$fixture" "$generated"
                ;;
            aarch64:arm64|arm64:arm64|riscv64:riscv64)
                run_case "gen-elf-$arch-generator" "$generator" "$fixture" "$generated"
                ;;
            *)
                if command -v "$qemu" >/dev/null 2>&1; then
                    run_case "gen-elf-$arch-generator" "$qemu" "$generator" "$fixture" "$generated"
                else
                    skip "$arch native generator execution (install $qemu)"
                    continue
                fi
                ;;
        esac
        run_case "inspect-elf-$arch-generator" "$inspect" "$generated" \
            --expect-kind elf --expect-arch "$arch" \
            --loader-file "src/bin/elfloader_$arch.sc"
    done
}

run_cross_elf() {
    local arch="$1"
    local qemu="$2"
    local loader="zig-out/bin/elfscloader-$arch"
    local output="$out/test_elf_$arch.txt"
    rm -f "$output"

    local runner=("$qemu")
    case "$(uname -m):$arch" in
        i386:x86|i486:x86|i586:x86|i686:x86)
            runner=("$loader")
            ;;
        aarch64:arm64|arm64:arm64|riscv64:riscv64)
            runner=("$loader")
            ;;
        *)
            if ! command -v "$qemu" >/dev/null 2>&1; then
                skip "$arch execution (install $qemu)"
                return
            fi
            ;;
    esac

    if [ "${#runner[@]}" -eq 1 ] && [ "${runner[0]}" != "$loader" ]; then
        "${runner[@]}" "$loader" "$out/test_elf-$arch.sc" "$output" myarg1 myarg2 >"$out/logs/elf-$arch-loader.log" 2>&1 || fail "elf-$arch-loader"
    else
        "$loader" "$out/test_elf-$arch.sc" "$output" myarg1 myarg2 >"$out/logs/elf-$arch-loader.log" 2>&1 || fail "elf-$arch-loader"
    fi
    for _ in $(seq 1 300); do
        if [ -f "$output" ] && grep -Fq "auxv: AT_NULL" "$output"; then
            break
        fi
        sleep 0.1
    done
    [ -f "$output" ] && grep -Fq "auxv: AT_NULL" "$output" || fail "ELF $arch test produced no complete output: $output"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        grep -Fq -- "$line" "$output" || fail "ELF $arch output is missing: $line"
    done <test/expected/elf_test_elf.txt
    pass "elf-$arch-run"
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
        --loader-file src/bin/dotnetloader_x64.sc --raw-out "$out/dotnet64.raw"
    assert_grep "$out/logs/inspect-dotnet64.log" "blob magic=314e4c44"

    run_case gen-dotnet32 "$gen" -a x86 "$hello" "$out/dotnet32.sc"
    run_case inspect-dotnet32 "$inspect" "$out/dotnet32.sc" \
        --expect-kind pe --expect-type 2 --expect-args-len 0 \
        --loader-file src/bin/dotnetloader_x86.sc
    assert_grep "$out/logs/inspect-dotnet32.log" "arch=x86"

    if [ -f "$fixtures/hello_args_x64.exe" ]; then
        run_case gen-dotnet-pe32plus "$gen" -a x64 "$fixtures/hello_args_x64.exe" "$out/dotnet_pe32plus.sc"
        run_case inspect-dotnet-pe32plus "$inspect" "$out/dotnet_pe32plus.sc" \
            --expect-kind pe --expect-type 2 --loader-file src/bin/dotnetloader_x64.sc
        assert_grep "$out/logs/inspect-dotnet-pe32plus.log" "arch=x64"
    else
        skip "PE32+ .NET fixture unavailable"
    fi

    run_case gen-dotnet-args "$gen" -p "a b" "$hello" "$out/dotnet_args.sc"
    run_case inspect-dotnet-args "$inspect" "$out/dotnet_args.sc" \
        --expect-type 2 --expect-args-len 3 \
        --loader-file src/bin/dotnetloader_x64.sc

    run_case gen-dotnet-noargs "$gen" "$fixtures/hello_none.exe" "$out/dotnet_noargs.sc"
    run_case inspect-dotnet-noargs "$inspect" "$out/dotnet_noargs.sc" \
        --expect-type 2 --expect-args-len 0

    run_case gen-dotnet-dll "$gen" -c Demo.Lib -m Run -p "x y" "$fixtures/lib_static.dll" "$out/dotnet_dll.sc"
    run_case inspect-dotnet-dll "$inspect" "$out/dotnet_dll.sc" \
        --expect-type 1 --expect-class Demo.Lib --expect-method Run \
        --expect-args-len 3 --loader-file src/bin/dotnetloader_x64.sc

    run_case gen-dotnet-domain "$gen" -d demo "$hello" "$out/dotnet_domain.sc"
    run_case inspect-dotnet-domain "$inspect" "$out/dotnet_domain.sc" \
        --expect-type 2 --expect-domain demo

    run_case gen-dotnet-runtime "$gen" -r v2.0.50727 "$hello" "$out/dotnet_runtime.sc"
    run_case inspect-dotnet-runtime "$inspect" "$out/dotnet_runtime.sc" \
        --expect-runtime v2.0.50727

    # -w is ignored for .NET assemblies.
    run_case gen-dotnet-wipe "$gen" -w "$hello" "$out/dotnet_wipe.sc"
    run_case inspect-dotnet-wipe "$inspect" "$out/dotnet_wipe.sc" --expect-wipe 0

    run_case dry-run-dotnet "$gen" --dry-run "$hello"
    assert_grep "$out/logs/dry-run-dotnet.log" "dry-run: supported .NET EXE"

    run_case_expect 1 gen-dotnet-dll-missing-class "$gen" "$fixtures/lib_static.dll" "$out/dotnet_bad.sc"
    assert_no_file "$out/dotnet_bad.sc"

    run_case dry-run-dotnet-dll "$gen" --dry-run "$fixtures/lib_static.dll"
    assert_grep "$out/logs/dry-run-dotnet-dll.log" "dry-run: supported .NET DLL"

    if command -v python3 >/dev/null 2>&1; then
        run_case make-mixed python3 test/tools/mutate_mixed.py "$hello" "$out/mixed.exe"
        run_case_expect 3 dry-run-mixed "$gen" --dry-run "$out/mixed.exe"
        assert_grep "$out/logs/dry-run-mixed.log" "mixed-mode"
        run_case_expect 3 gen-mixed "$gen" "$out/mixed.exe" "$out/mixed.sc"
        assert_no_file "$out/mixed.sc"
        if [ -f "$fixtures/hello_args_x64.exe" ]; then
            run_case make-arm64-dotnet python3 test/tools/mutate_pe_machine.py \
                "$fixtures/hello_args_x64.exe" "$out/arm64_dotnet.exe" 0xaa64
            run_case gen-arm64-dotnet "$gen" "$out/arm64_dotnet.exe" "$out/arm64_dotnet.sc"
            run_case inspect-arm64-dotnet "$inspect" "$out/arm64_dotnet.sc" \
                --expect-kind pe --expect-arch arm64 --expect-type 2 \
                --loader-file src/bin/dotnetloader_arm64.sc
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

    sentinel="$out/dry-run-sentinel.sc"
    printf 'keep existing output\n' >"$sentinel"
    run_case dry-run-pe64 "$gen" --dry-run testdata/rusthello64.exe "$sentinel"
    assert_grep "$out/logs/dry-run-pe64.log" "dry-run: supported PE x64"
    assert_grep "$sentinel" "keep existing output"
    run_case dry-run-elf "$gen" --dry-run "$test_elf"

    # --- PE branches -----------------------------------------------------
    run_case gen-pe64 "$gen" testdata/rusthello64.exe "$out/pe64.sc"
    run_case inspect-pe64 "$inspect" "$out/pe64.sc" --expect-kind pe --expect-wipe 0 \
        --loader-file src/bin/peloader_x64.sc --raw-out "$out/pe64.raw" \
        --loader-source-out "$out/pe64.source" \
        --loader-out "$out/pe64.loader"
    assert_same "$out/pe64.raw" testdata/rusthello64.exe
    assert_differs "$out/pe64.loader" "$out/pe64.source"
    assert_grep "$out/logs/gen-pe64.log" "blocks="

    run_case gen-pe32 "$gen" testdata/rusthello32.exe "$out/pe32.sc"
    run_case inspect-pe32 "$inspect" "$out/pe32.sc" --expect-kind pe --expect-wipe 0 \
        --loader-file src/bin/peloader_x86.sc --raw-out "$out/pe32.raw" \
        --loader-source-out "$out/pe32.source" \
        --loader-out "$out/pe32.loader"
    assert_same "$out/pe32.raw" testdata/rusthello32.exe
    assert_differs "$out/pe32.loader" "$out/pe32.source"

    run_case gen-pe64-w "$gen" -w testdata/rusthello64.exe "$out/pe64_w.sc"
    run_case inspect-pe64-w "$inspect" "$out/pe64_w.sc" --expect-kind pe --expect-wipe 1 \
        --loader-file src/bin/peloader_x64.sc --raw-out "$out/pe64_w.raw"
    assert_same "$out/pe64_w.raw" testdata/rusthello64.exe

    # --- ELF branch ------------------------------------------------------
    run_case gen-elf "$gen" "$test_elf" "$out/test_elf.sc"
    run_case inspect-elf "$inspect" "$out/test_elf.sc" --expect-kind elf \
        --loader-file src/bin/elfloader_x64.sc --raw-out "$out/test_elf.raw" \
        --loader-source-out "$out/test_elf.source" \
        --loader-out "$out/test_elf.loader"
    assert_same "$out/test_elf.raw" "$test_elf"
    assert_differs "$out/test_elf.loader" "$out/test_elf.source"
    assert_grep "$out/logs/inspect-elf.log" "elf class=2"

    run_case gen-elf-seed-a "$gen" -s 0x1234 "$test_elf" "$out/seed_a.sc"
    run_case inspect-elf-seed-a "$inspect" "$out/seed_a.sc" --loader-out "$out/seed_a.loader"
    run_case gen-elf-seed-b "$gen" --seed 0x1234 "$test_elf" "$out/seed_b.sc"
    run_case inspect-elf-seed-b "$inspect" "$out/seed_b.sc" --loader-out "$out/seed_b.loader"
    assert_same "$out/seed_a.loader" "$out/seed_b.loader"
    run_case gen-elf-seed-c "$gen" -s 0x1235 "$test_elf" "$out/seed_c.sc"
    run_case inspect-elf-seed-c "$inspect" "$out/seed_c.sc" --loader-out "$out/seed_c.loader"
    assert_differs "$out/seed_a.loader" "$out/seed_c.loader"

    rm -f "$out/batch_1.sc" "$out/batch_2.sc" "$out/batch_3.sc" "$out/batch.sc"
    run_case gen-batch "$gen" -n 3 "$test_elf" "$out/batch.sc"
    assert_no_file "$out/batch.sc"
    for i in 1 2 3; do
        assert_file "$out/batch_$i.sc"
        run_case "inspect-batch-$i" "$inspect" "$out/batch_$i.sc" \
            --expect-kind elf --loader-file src/bin/elfloader_x64.sc \
            --raw-out "$out/batch_$i.raw"
        assert_same "$out/batch_$i.raw" "$test_elf"
    done
    assert_differs "$out/batch_1.sc" "$out/batch_2.sc"
    assert_line_count 1 "compress..." "$out/logs/gen-batch.log"

    check_cross_elf_envelopes
    check_cross_generators

    cp "$test_elf" "$out/incompressible.elf" || fail "copy incompressible fixture"
    head -c 1048576 /dev/urandom >>"$out/incompressible.elf"
    run_case_expect 5 gen-incompressible "$gen" "$out/incompressible.elf" "$out/incompressible.sc"
    assert_no_file "$out/incompressible.sc"

    # --- CLI and error paths --------------------------------------------
    run_case gen-help "$gen" -h
    assert_grep "$out/logs/gen-help.log" "usage:"
    run_case_expect 1 gen-bad-arch "$gen" -a arm testdata/rusthello64.exe "$out/bad_arch.sc"
    assert_no_file "$out/bad_arch.sc"
    run_case_expect 1 gen-bad-count "$gen" -n 0 testdata/rusthello64.exe "$out/bad_count.sc"
    assert_no_file "$out/bad_count.sc"
    run_case_expect 2 gen-missing "$gen" "$out/does-not-exist.exe" "$out/missing.sc"
    assert_no_file "$out/missing.sc"

    head -c 128 /dev/urandom >"$out/random.bin"
    run_case_expect 3 dry-run-random "$gen" --dry-run "$out/random.bin"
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
            -o "$out/test_pe_arm64.exe" testdata/pe/test_pe.c
        run_case gen-arm64 "$gen" "$out/test_pe_arm64.exe" "$out/arm64.sc"
        run_case inspect-arm64 "$inspect" "$out/arm64.sc" \
            --expect-kind pe --expect-arch arm64 \
            --loader-file src/bin/peloader_arm64.sc --raw-out "$out/arm64.raw"
        assert_same "$out/arm64.raw" "$out/test_pe_arm64.exe"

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
        --loader-file src/bin/elfloader_x64.sc --raw-out "$out/test_elf.raw"
    assert_same "$out/test_elf.raw" "$test_elf"

    check_cross_elf_envelopes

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

    run_cross_elf x86 qemu-i386
    run_cross_elf arm64 qemu-aarch64
    run_cross_elf riscv64 qemu-riscv64
else
    echo "unknown mode: $mode" >&2
    exit 2
fi

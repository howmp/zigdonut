#!/usr/bin/env bash
# Nightly / manual Windows 7 PE/.NET end-to-end test over the optional
# winremote HTTP service, including the .NET 2.0 fallback.
#
# Required environment:
#   WINREMOTE_URL, WINREMOTE_USER, WINREMOTE_PASS   (see test/tools/winremote.py)
# Optional:
#   ZIGDONUT_CLR_INSTALL_ROOT   CLR root containing only v2.0.50727. When
#                               unset, a temporary v2-only junction is created
#                               on the remote host and removed afterwards
#                               (needed when v4 coexists).
#
# Missing credentials or an unreachable service is reported as SKIP, not PASS.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root" || exit 1

out="$root/zig-cache/test/win7"
mkdir -p "$out/logs"

skip() {
    echo "SKIP: $*"
    exit 0
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

if [ -z "${WINREMOTE_URL:-}" ]; then
    skip "WINREMOTE_URL is not set"
fi

python3 test/tools/winremote.py health >"$out/logs/health.log" 2>&1 || skip "winremote health check failed (see $out/logs/health.log)"
echo "PASS: winremote health"

remote_dir='C:\zigdonut-test-'"$$"

win() {
    python3 test/tools/winremote.py exec "$1" cmd
}

win "mkdir $remote_dir" >"$out/logs/mkdir.log" 2>&1 || fail "mkdir $remote_dir"

cleanup() {
    # Drop the auto-created v2 junction first: `rmdir /s` must never recurse
    # into the CLR directory it points at.
    win "if exist $remote_dir\\clr-v2\\v2.0.50727 rmdir $remote_dir\\clr-v2\\v2.0.50727" \
        >/dev/null 2>&1 || true
    win "rmdir /s /q $remote_dir" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Build a v2-only CLR root on the remote host. The loader probes v4 before
# the runtime requested with `-r`, so when a machine ships both v4 and v2 the
# only way to exercise the v2 path is to hide v4 through COMPLUS_InstallRoot.
# Prints the remote root directory on success.
makeV2ClrRoot() {
    local fw=""
    local candidate
    for candidate in Framework64 Framework; do
        if win "if exist %WINDIR%\\Microsoft.NET\\$candidate\\v2.0.50727\\mscorlib.dll (exit /b 0) else (exit /b 1)" \
            >"$out/logs/clr-v2-detect.log" 2>&1; then
            fw="$candidate"
            break
        fi
    done
    [ -n "$fw" ] || return 1

    win "mkdir $remote_dir\\clr-v2" >"$out/logs/clr-v2-mklink.log" 2>&1 || return 1
    win "mklink /J $remote_dir\\clr-v2\\v2.0.50727 %WINDIR%\\Microsoft.NET\\$fw\\v2.0.50727" \
        >>"$out/logs/clr-v2-mklink.log" 2>&1 || return 1
    printf '%s' "$remote_dir\\clr-v2"
}

# The Linux generator produces the same envelopes consumed by the Windows
# loader; only the runners have to execute on Windows.
gen="$root/zig-out/bin/zigdonut"
runner32="$root/zig-out/bin/runner32.exe"
runner64="$root/zig-out/bin/runner64.exe"
[ -x "$gen" ] || fail "missing $gen (run zig build)"
[ -f "$runner32" ] || fail "missing $runner32 (run zig build runners)"
[ -f "$runner64" ] || fail "missing $runner64 (run zig build runners)"

fixtures="$out/fixtures"
"$root/test/scripts/make_fixtures.sh" "$fixtures" >"$out/logs/fixtures.log" 2>&1 || fail "make_fixtures"
[ -f "$fixtures/hello_args.exe" ] || skip "no .NET fixture compiler"
[ -f "$fixtures/lib_static.dll" ] || skip "no .NET library fixture"

for r in "$runner32" "$runner64"; do
    python3 test/tools/winremote.py upload "$r" "$remote_dir" >"$out/logs/upload-$(basename "$r").log" 2>&1 \
        || fail "upload $(basename "$r")"
done

# run_case <name> <sc> <runner> <want_exit> <expected stdout> <thread line>
#          [clr install root] [extra runner args...]
#
# want_exit is the process exit code reported by winremote. Loaders that
# return normally are wrapped by the runner in ExitProcess(code), so it also
# equals the shellcode status. PE loaders call ExitProcess themselves: they
# print no "[runner] thread exit" line, hence the separate thread-line flag.
run_case() {
    local name="$1"
    local sc="$2"
    local runner="$3"
    local want_exit="$4"
    local expected="$5"
    local want_thread="$6"
    local clr_root="${7:-}"
    local -a runner_args=()
    if [ "$#" -gt 7 ]; then
        shift 7
        runner_args=("$@")
    fi

    local log="$out/logs/$name.log"
    local base
    base="$(basename "$sc")"
    python3 test/tools/winremote.py upload "$sc" "$remote_dir" >"$log" 2>&1 || fail "$name upload"

    local -a env=()
    [ -n "$clr_root" ] && env+=("COMPLUS_InstallRoot=$clr_root")

    local -a remote_argv=("$runner" "$base")
    [ "${#runner_args[@]}" -gt 0 ] && remote_argv+=("${runner_args[@]}")
    python3 test/tools/winremote.py exec "cd /d $remote_dir && ${remote_argv[*]}" cmd 60 \
        ${env[@]+"${env[@]}"} >>"$log" 2>&1
    local got_exit=$?

    if [ "$got_exit" -ne "$want_exit" ]; then
        fail "$name: exit $got_exit, want $want_exit (see $log)"
    fi
    if [ "$want_thread" = "1" ] && ! grep -Fq "[runner] thread exit $want_exit" "$log"; then
        fail "$name: missing '[runner] thread exit $want_exit' (see $log)"
    fi
    if [ -n "$expected" ] && ! grep -Fq -- "$expected" "$log"; then
        fail "$name: missing '$expected' (see $log)"
    fi
    echo "PASS: $name"
}

# ---------------------------------------------------------------------------
# PE x86 / x64 (no CLR involved)
# ---------------------------------------------------------------------------

pe32_fixture="$out/test_pe_x86.exe"
pe64_fixture="$out/test_pe_x64.exe"
zig cc -target x86-windows-gnu -O2 -o "$pe32_fixture" testdata/pe/test_pe.c \
    >"$out/logs/build-pe32.log" 2>&1 || fail "compile pe32 TLS fixture"
zig cc -target x86_64-windows-gnu -O2 -o "$pe64_fixture" testdata/pe/test_pe.c \
    >"$out/logs/build-pe64.log" 2>&1 || fail "compile pe64 TLS fixture"
echo "PASS: compile-pe-tls-fixtures"

sc="$out/pe32.sc"
"$gen" -w "$pe32_fixture" "$sc" >"$out/logs/gen-pe32.log" 2>&1 || fail "generate pe32"
run_case "pe32-tls" "$sc" runner32.exe 0 "test pe tls=8" 0

sc="$out/pe64.sc"
"$gen" -w "$pe64_fixture" "$sc" >"$out/logs/gen-pe64.log" 2>&1 || fail "generate pe64"
run_case "pe64-tls" "$sc" runner64.exe 0 "test pe tls=8" 0

# ---------------------------------------------------------------------------
# .NET cases
# ---------------------------------------------------------------------------

gen_dotnet() {
    local name="$1"
    shift
    local sc="$out/$name.sc"
    "$gen" "$@" "$sc" >"$out/logs/gen-$name.log" 2>&1 || fail "generate $name"
    printf '%s' "$sc"
}

# .NET EXE with args, x86 and x64.
sc="$(gen_dotnet dotnet32_args -a x86 -p 'a b' "$fixtures/hello_args.exe")"
run_case "dotnet32-args" "$sc" runner32.exe 0 "hello: a|b count=2" 1

sc="$(gen_dotnet dotnet64_args -p 'a b' "$fixtures/hello_args.exe")"
run_case "dotnet64-args" "$sc" runner64.exe 0 "hello: a|b count=2" 1

# PE32+ managed assembly loaded by the x64 loader.
sc="$(gen_dotnet dotnet64_pe32plus -a x64 -p 'p q' "$fixtures/hello_args_x64.exe")"
run_case "dotnet64-pe32plus" "$sc" runner64.exe 0 "hello: p|q count=2" 1

# Main() without parameters.
sc="$(gen_dotnet dotnet_noargs "$fixtures/hello_none.exe")"
run_case "dotnet-noargs" "$sc" runner64.exe 0 "hello-noargs" 1

# Host command line: the runner's own argv[0] must be dropped. The loader
# keeps the remaining host argv, so the shellcode path is still argv[0] here.
sc="$(gen_dotnet dotnet_hostargs "$fixtures/hello_args.exe")"
run_case "dotnet-hostargs" "$sc" runner64.exe 0 "h1|h2 count=3" 1 "" h1 h2
if grep -Fq "runner64.exe" "$out/logs/dotnet-hostargs.log"; then
    fail "dotnet-hostargs: host executable leaked into argv"
fi

# .NET DLL static method, default AppDomain and a named domain.
sc="$(gen_dotnet dotnet_dll -c Demo.Lib -m Run -p 'x y' "$fixtures/lib_static.dll")"
run_case "dotnet-dll-default" "$sc" runner64.exe 0 "lib: x,y" 1

sc="$(gen_dotnet dotnet_dll_domain -c Demo.Lib -m Run -p 'x y' -d demo "$fixtures/lib_static.dll")"
run_case "dotnet-dll-domain" "$sc" runner64.exe 0 "lib: x,y" 1

sc="$(gen_dotnet dotnet_dll32 -a x86 -c Demo.Lib -m Run -p 'x y' "$fixtures/lib_static.dll")"
run_case "dotnet-dll-x86" "$sc" runner32.exe 0 "lib: x,y" 1

# Default runtime selection (v4 on this machine).
sc="$(gen_dotnet dotnet_runtime "$fixtures/runtime_info.exe")"
run_case "dotnet-runtime-v4" "$sc" runner64.exe 0 "Environment.Version=4." 1

# Wrong class/method must return 6/7, not crash.
sc="$(gen_dotnet dotnet_bad -c Bad -m Bad "$fixtures/lib_static.dll")"
# 6 = unknown class, 7 = unknown method.
bad_exit=0
for code in 6 7; do
    log="$out/logs/dotnet-bad-$code.log"
    python3 test/tools/winremote.py upload "$sc" "$remote_dir" >"$out/logs/dotnet-bad-upload.log" 2>&1 \
        || fail "dotnet-bad upload"
    python3 test/tools/winremote.py exec "cd /d $remote_dir && runner64.exe $(basename "$sc")" cmd 60 \
        >"$log" 2>&1
    rc=$?
    if [ "$rc" -eq "$code" ]; then
        bad_exit="$code"
        break
    fi
done
if [ "$bad_exit" = "0" ]; then
    fail "dotnet-bad: loader did not return 6 or 7"
fi
echo "PASS: dotnet-bad-class-method (exit $bad_exit)"

# Long argument: 8000 bytes.
long_args="$(python3 -c 'print("z" * 8000, end="")')"
sc="$(gen_dotnet dotnet_long_args -p "$long_args" "$fixtures/hello_args.exe")"
run_case "dotnet-long-args" "$sc" runner64.exe 0 "count=1" 1

# Repeated execution in fresh processes.
sc="$(gen_dotnet dotnet_repeat -p 'r1 r2' "$fixtures/hello_args.exe")"
for i in $(seq 1 10); do
    run_case "dotnet-repeat-$i" "$sc" runner64.exe 0 "hello: r1|r2 count=2" 1
done

# ---------------------------------------------------------------------------
# .NET 2.0 fallback (nightly)
# ---------------------------------------------------------------------------

if [ ! -f "$fixtures/runtime2.exe" ]; then
    fail "runtime2.exe fixture is required for the v2 fallback"
fi
clr_root="${ZIGDONUT_CLR_INSTALL_ROOT:-}"
if [ -z "$clr_root" ]; then
    # Hide a coexisting v4 so the loader's second candidate (v2) wins.
    # Explicit ZIGDONUT_CLR_INSTALL_ROOT always takes precedence.
    clr_root="$(makeV2ClrRoot)" || fail "v2.0.50727 CLR not found on the remote host"
fi
echo "using CLR install root: $clr_root"
# The install root only applies to this case so the rest of the suite
# keeps exercising the default runtime.
sc="$(gen_dotnet dotnet_runtime2 -r v2.0.50727 "$fixtures/runtime2.exe")"
run_case "dotnet-runtime-v2" "$sc" runner64.exe 0 "Environment.Version=2.0.50727" 1 \
    "$clr_root"

echo "All Win7 remote tests passed."

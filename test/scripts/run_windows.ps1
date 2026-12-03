# Windows PE / .NET end-to-end tests.
#
# Invoked by `zig build test-win`. Requires a Windows host with .NET Framework
# 4.x for the managed cases; PE cases work without it. Missing fixtures are
# reported as SKIP, never as PASS. With ZIGDONUT_TEST_V2=1 the v2 CLR and csc
# are required and missing prerequisites are failures.

param(
    [Parameter(Mandatory = $true)][string]$Generator,
    [Parameter(Mandatory = $true)][string]$Runner32,
    [Parameter(Mandatory = $true)][string]$Runner64,
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$OutDir
)

$ErrorActionPreference = "Stop"
Set-Location $Root
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$script:LastLog = $null

function Fail([string]$Message) {
    Write-Host "FAIL: $Message" -ForegroundColor Red
    if ($script:LastLog -and (Test-Path $script:LastLog)) {
        Write-Host "---- $script:LastLog"
        # -Tail needs PowerShell 3; Windows 7 ships PowerShell 2.
        Get-Content $script:LastLog | Select-Object -Last 80
    }
    exit 1
}

function Pass([string]$Message) {
    Write-Host "PASS: $Message"
}

function Skip([string]$Message) {
    Write-Host "SKIP: $Message"
}

# Windows PowerShell 2 turns native stderr into an error record, and
# $ErrorActionPreference = "Stop" then aborts the script. The generator logs
# progress to stderr, so relax the preference while it runs.
function Invoke-GeneratorRaw {
    param([string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $Generator @Arguments 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ Output = $output; Code = $code }
}

function Invoke-Generator {
    param([string[]]$Arguments, [string]$Name)
    $log = Join-Path $OutDir "$Name.log"
    $script:LastLog = $log
    $r = Invoke-GeneratorRaw $Arguments
    Set-Content -Path $log -Value $r.Output
    if ($r.Code -ne 0) {
        Fail "$Name (generator exit $($r.Code))"
    }
    Pass $Name
}

function Invoke-GeneratorExpect {
    param([int]$Want, [string[]]$Arguments, [string]$Name)
    $log = Join-Path $OutDir "$Name.log"
    $script:LastLog = $log
    $r = Invoke-GeneratorRaw $Arguments
    Set-Content -Path $log -Value $r.Output
    if ($r.Code -ne $Want) {
        Fail "$Name (generator exit $($r.Code), want $Want)"
    }
    Pass $Name
}

function Invoke-Runner {
    param(
        [string]$Runner,
        [string]$Sc,
        [string[]]$Arguments = @(),
        [int]$TimeoutSec = 30,
        [string]$ClrRoot = ""
    )
    $id = [guid]::NewGuid().ToString("N")
    $stdout = Join-Path $OutDir "runner-$id.out"
    $stderr = Join-Path $OutDir "runner-$id.err"
    $argList = @($Sc) + $Arguments
    $quoted = $argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }

    # Start-Process -PassThru hides ExitCode on PowerShell 2, so drive
    # System.Diagnostics.Process directly. The runner emits little on stderr,
    # which keeps this stdout-then-stderr read free of pipe deadlocks.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Runner
    $psi.Arguments = ($quoted -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($ClrRoot) {
        # Force the v2 fallback on machines that also ship v4.
        $psi.EnvironmentVariables["COMPLUS_InstallRoot"] = $ClrRoot
    }

    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    if (-not $p.Start()) {
        Fail "could not start $Runner"
    }
    $out = $p.StandardOutput.ReadToEnd()
    $err = $p.StandardError.ReadToEnd()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        $script:LastLog = $stderr
        Set-Content -Path $stderr -Value $err
        Fail "timeout after $TimeoutSec s: $Runner $argList"
    }
    $p.WaitForExit()
    Set-Content -Path $stdout -Value $out
    Set-Content -Path $stderr -Value $err

    $threadCode = $null
    if ($err -match '\[runner\] thread exit (\d+)') {
        $threadCode = [int]$matches[1]
    }
    return [pscustomobject]@{
        Out = $out
        Err = $err
        ExitCode = $p.ExitCode
        ThreadCode = $threadCode
    }
}

function Assert-Contains {
    param($Result, [string]$Needle, [string]$Name)
    if (-not $Result.Out.Contains($Needle)) {
        $script:LastLog = $null
        Fail "$Name (stdout missing '$Needle'; exit=$($Result.ExitCode) thread=$($Result.ThreadCode))"
    }
}

function Assert-ThreadZero {
    param($Result, [string]$Name)
    if ($null -eq $Result.ThreadCode) {
        Fail "$Name (runner did not report a thread exit code)"
    }
    if ($Result.ThreadCode -ne 0) {
        Fail "$Name (thread exit $($Result.ThreadCode), want 0)"
    }
}

function Assert-NotContains {
    param($Result, [string]$Needle, [string]$Name)
    if ($Result.Out.Contains($Needle)) {
        Fail "$Name (stdout unexpectedly contains '$Needle')"
    }
}

function Assert-NoFile([string]$Path, [string]$Name) {
    if (Test-Path $Path) {
        Fail "$Name (unexpected output file: $Path)"
    }
}

function Find-Csc([string]$Version) {
    foreach ($framework in @("Framework64", "Framework")) {
        $p = Join-Path $env:WINDIR "Microsoft.NET\$framework\$Version\csc.exe"
        if (Test-Path $p) { return $p }
    }
    return $null
}

# Create a directory that exposes only v2.0.50727. The loader probes v4
# first, so a machine that ships both v4 and v2 needs v4 hidden through
# COMPLUS_InstallRoot to exercise the v2 path. Windows 7 ships PowerShell 2,
# so use `cmd /c mklink /J` instead of New-Item -ItemType Junction.
function New-ClrV2Root([string]$Root) {
    $v2 = $null
    foreach ($framework in @("Framework64", "Framework")) {
        $p = Join-Path $env:WINDIR "Microsoft.NET\$framework\v2.0.50727"
        if (Test-Path (Join-Path $p "mscorlib.dll")) { $v2 = $p; break }
    }
    if (-not $v2) { return $null }

    $dir = Join-Path $Root "clr-v2"
    $link = Join-Path $dir "v2.0.50727"
    if (Test-Path $link) { cmd /c rmdir "$link" | Out-Null }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    cmd /c mklink /J "$link" "$v2" | Out-Null
    if ($LASTEXITCODE -ne 0) { return $null }
    return $dir
}

function Remove-ClrV2Root([string]$Root) {
    $dir = Join-Path $Root "clr-v2"
    $link = Join-Path $dir "v2.0.50727"
    # Remove the junction itself first; never recurse into the CLR directory.
    if (Test-Path $link) { cmd /c rmdir "$link" | Out-Null }
    if (Test-Path $dir) { Remove-Item -Force -Recurse $dir -ErrorAction SilentlyContinue }
}

function Build-Fixtures([string]$Csc, [string]$Fixtures) {
    New-Item -ItemType Directory -Force -Path $Fixtures | Out-Null
    & $Csc /nologo /out:"$Fixtures\hello_args.exe" "test\fixtures\dotnet\hello_args.cs" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "csc hello_args" }
    & $Csc /nologo /platform:x64 /out:"$Fixtures\hello_args_x64.exe" "test\fixtures\dotnet\hello_args.cs" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "csc hello_args_x64" }
    & $Csc /nologo /out:"$Fixtures\hello_none.exe" "test\fixtures\dotnet\hello_none.cs" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "csc hello_none" }
    & $Csc /nologo /target:library /out:"$Fixtures\lib_static.dll" "test\fixtures\dotnet\lib_static.cs" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "csc lib_static" }
    & $Csc /nologo /out:"$Fixtures\runtime_info.exe" "test\fixtures\dotnet\runtime_info.cs" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "csc runtime_info" }
}

function Build-PeFixture([string]$Target, [string]$Name) {
    $path = Join-Path $OutDir "$Name.exe"
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & zig cc "-target" $Target "-O2" "-o" $path "testdata\pe\test_pe.c" 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        Write-Host $output
        Fail "compile $Name"
    }
    Pass "compile $Name"
    return $path
}

# ---------------------------------------------------------------------------
# PE cases (no CLR required)
# ---------------------------------------------------------------------------

$pe32Exe = Build-PeFixture "x86-windows-gnu" "test_pe_x86"
$pe32 = Join-Path $OutDir "pe32_tls.sc"
Invoke-Generator @("-w", $pe32Exe, $pe32) "gen-pe32-tls"
$r = Invoke-Runner $Runner32 $pe32
if ($r.ExitCode -ne 0) { Fail "pe32 exit $($r.ExitCode)" }
if (-not $r.Out.Contains("test pe tls=8")) { Fail "pe32 stdout missing TLS result" }
Pass "pe32-tls"

$pe64Exe = Build-PeFixture "x86_64-windows-gnu" "test_pe_x64"
$pe64 = Join-Path $OutDir "pe64_tls.sc"
Invoke-Generator @("-w", $pe64Exe, $pe64) "gen-pe64-tls"
$r = Invoke-Runner $Runner64 $pe64
if ($r.ExitCode -ne 0) { Fail "pe64 exit $($r.ExitCode)" }
if (-not $r.Out.Contains("test pe tls=8")) { Fail "pe64 stdout missing TLS result" }
Pass "pe64-tls"

# ---------------------------------------------------------------------------
# .NET cases
# ---------------------------------------------------------------------------

$fixtures = Join-Path $OutDir "fixtures"
$csc = Find-Csc "v4.0.30319"
if (-not $csc) {
    $mcs = Get-Command mcs -ErrorAction SilentlyContinue
    if ($mcs) { $csc = $mcs.Source }
}
if (-not $csc) {
    Skip ".NET E2E (neither csc.exe v4.0.30319 nor mcs found)"
    exit 0
}

Build-Fixtures $csc $fixtures
$hello = Join-Path $fixtures "hello_args.exe"
$helloNoArgs = Join-Path $fixtures "hello_none.exe"
$lib = Join-Path $fixtures "lib_static.dll"
$runtimeInfo = Join-Path $fixtures "runtime_info.exe"

# .NET EXE x86 with explicit args.
$sc = Join-Path $OutDir "dotnet32_args.sc"
Invoke-Generator @("-a", "x86", "-p", "a b", $hello, $sc) "gen-dotnet32-args"
$r = Invoke-Runner $Runner32 $sc
Assert-ThreadZero $r "dotnet32 args"
Assert-Contains $r "hello: a|b count=2" "dotnet32 args"
Pass "dotnet32-args"

# .NET EXE x64 with explicit args.
$sc = Join-Path $OutDir "dotnet64_args.sc"
Invoke-Generator @("-p", "a b", $hello, $sc) "gen-dotnet64-args"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet64 args"
Assert-Contains $r "hello: a|b count=2" "dotnet64 args"
Pass "dotnet64-args"

# PE32+ .NET EXE x64.
$helloX64 = Join-Path $fixtures "hello_args_x64.exe"
$sc = Join-Path $OutDir "dotnet64_pe32plus.sc"
Invoke-Generator @("-a", "x64", "-p", "p q", $helloX64, $sc) "gen-dotnet64-pe32plus"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet64 pe32plus"
Assert-Contains $r "hello: p|q count=2" "dotnet64 pe32plus"
Pass "dotnet64-pe32plus"

# Main() without parameters.
$sc = Join-Path $OutDir "dotnet_noargs.sc"
Invoke-Generator @($helloNoArgs, $sc) "gen-dotnet-noargs"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet noargs"
Assert-Contains $r "hello-noargs" "dotnet noargs"
Pass "dotnet-noargs"

# Host command line: the runner's own argv[0] must be dropped. The loader
# keeps the rest of the host argv, so the shellcode path is still argv[0].
$sc = Join-Path $OutDir "dotnet_hostargs.sc"
Invoke-Generator @($hello, $sc) "gen-dotnet-hostargs"
$r = Invoke-Runner -Runner $Runner64 -Sc $sc -Arguments @("h1", "h2")
Assert-ThreadZero $r "dotnet hostargs"
Assert-Contains $r "h1|h2 count=3" "dotnet hostargs"
Assert-NotContains $r "runner64.exe" "dotnet hostargs"
Pass "dotnet-hostargs"

# .NET DLL static method, default AppDomain and a named domain.
$sc = Join-Path $OutDir "dotnet_dll.sc"
Invoke-Generator @("-c", "Demo.Lib", "-m", "Run", "-p", "x y", $lib, $sc) "gen-dotnet-dll-default"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet dll default domain"
Assert-Contains $r "lib: x,y" "dotnet dll default domain"
Pass "dotnet-dll-default"

$sc = Join-Path $OutDir "dotnet_dll_domain.sc"
Invoke-Generator @("-c", "Demo.Lib", "-m", "Run", "-p", "x y", "-d", "demo", $lib, $sc) "gen-dotnet-dll-domain"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet dll named domain"
Assert-Contains $r "lib: x,y" "dotnet dll named domain"
Pass "dotnet-dll-domain"

# .NET DLL x86 static method.
$sc = Join-Path $OutDir "dotnet_dll32.sc"
Invoke-Generator @("-a", "x86", "-c", "Demo.Lib", "-m", "Run", "-p", "x y", $lib, $sc) "gen-dotnet-dll32"
$r = Invoke-Runner $Runner32 $sc
Assert-ThreadZero $r "dotnet dll x86"
Assert-Contains $r "lib: x,y" "dotnet dll x86"
Pass "dotnet-dll-x86"

# Runtime version selection (v4 on a normal machine).
$sc = Join-Path $OutDir "dotnet_runtime.sc"
Invoke-Generator @($runtimeInfo, $sc) "gen-dotnet-runtime"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet runtime"
Assert-Contains $r "Environment.Version=4." "dotnet runtime"
Pass "dotnet-runtime-v4"

# Wrong class/method must fail with loader code 7, not crash.
$sc = Join-Path $OutDir "dotnet_bad.sc"
Invoke-Generator @("-c", "Bad", "-m", "Bad", $lib, $sc) "gen-dotnet-bad"
$r = Invoke-Runner $Runner64 $sc
if ($null -eq $r.ThreadCode -or ($r.ThreadCode -ne 6 -and $r.ThreadCode -ne 7)) {
    Fail "dotnet bad class/method (thread=$($r.ThreadCode), want 6 or 7)"
}
Pass "dotnet-bad-method"

# Long argument: 8000 bytes succeed, 8101 is rejected by the generator.
$longOk = "c" * 8000
$sc = Join-Path $OutDir "dotnet_args_8000.sc"
Invoke-Generator @("-p", $longOk, $hello, $sc) "gen-dotnet-args-8000"
$r = Invoke-Runner $Runner64 $sc
Assert-ThreadZero $r "dotnet args 8000"
Assert-Contains $r "count=1" "dotnet args 8000"
Pass "dotnet-args-8000"

$longBad = "d" * 8101
$scBad = Join-Path $OutDir "dotnet_args_8101.sc"
Invoke-GeneratorExpect 1 @("-p", $longBad, $hello, $scBad) "gen-dotnet-args-8101"
Assert-NoFile $scBad "dotnet args 8101"

# Repeat the same shellcode 10 times in fresh processes.
$sc = Join-Path $OutDir "dotnet_repeat.sc"
Invoke-Generator @("-p", "r1 r2", $hello, $sc) "gen-dotnet-repeat"
for ($i = 1; $i -le 10; $i++) {
    $r = Invoke-Runner $Runner64 $sc
    Assert-ThreadZero $r "dotnet repeat $i"
    Assert-Contains $r "hello: r1|r2 count=2" "dotnet repeat $i"
}
Pass "dotnet-repeat-10"

# Optional v2-only environment (Win7 nightly or explicitly isolated runner).
# When v4 coexists with v2, a temporary v2-only junction is created under
# $OutDir automatically; ZIGDONUT_CLR_INSTALL_ROOT overrides it.
if ($env:ZIGDONUT_TEST_V2 -eq "1") {
    $csc2 = Find-Csc "v2.0.50727"
    if (-not $csc2) {
        Fail "v2 fallback (csc v2.0.50727 not found)"
    } else {
        & $csc2 /nologo /out:"$fixtures\runtime2.exe" "test\fixtures\dotnet\runtime_info.cs" | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "csc runtime2" }
        $sc = Join-Path $OutDir "dotnet_runtime2.sc"
        Invoke-Generator @("-r", "v2.0.50727", "$fixtures\runtime2.exe", $sc) "gen-dotnet-v2"
        $clrRoot = $env:ZIGDONUT_CLR_INSTALL_ROOT
        $autoClrRoot = $false
        if (-not $clrRoot) {
            # Hide a coexisting v4 so the loader's second candidate (v2) wins.
            $clrRoot = New-ClrV2Root $OutDir
            if ($clrRoot) { $autoClrRoot = $true }
        }
        if (-not $clrRoot) {
            Fail "v2 fallback (v2.0.50727 CLR not found; set ZIGDONUT_CLR_INSTALL_ROOT)"
        } else {
            Write-Host "using CLR install root: $clrRoot"
            $r = Invoke-Runner -Runner $Runner64 -Sc $sc -ClrRoot $clrRoot
            if ($autoClrRoot) { Remove-ClrV2Root $OutDir }
            Assert-ThreadZero $r "dotnet v2"
            Assert-Contains $r "Environment.Version=2.0.50727" "dotnet v2"
            Pass "dotnet-runtime-v2"
        }
    }
} else {
    Skip "v2 fallback (set ZIGDONUT_TEST_V2=1 on a v2-only machine)"
}

Write-Host "All Windows E2E tests passed."

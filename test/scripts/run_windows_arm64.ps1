param(
    [Parameter(Mandatory = $true)][string]$Generator,
    [Parameter(Mandatory = $true)][string]$Runner,
    [Parameter(Mandatory = $true)][string]$DebugLoader,
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$OutDir
)

$ErrorActionPreference = "Stop"
Set-Location $Root
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Fail([string]$Message) {
    Write-Host "FAIL: $Message" -ForegroundColor Red
    exit 1
}

function Pass([string]$Message) {
    Write-Host "PASS: $Message"
}

function Invoke-Native([string]$File, [string[]]$Arguments, [int]$TimeoutMs = 60000) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $File
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($arg in $Arguments) { $psi.ArgumentList.Add($arg) }

    $p = [System.Diagnostics.Process]::new()
    $p.StartInfo = $psi
    if (-not $p.Start()) { Fail "could not start $File" }
    $stdoutTask = $p.StandardOutput.ReadToEndAsync()
    $stderrTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) {
        try { $p.Kill() } catch { }
        Fail "timeout: $File"
    }
    $p.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    return [pscustomobject]@{
        Code = $p.ExitCode
        Stdout = $stdout
        Stderr = $stderr
    }
}

function Show-DebugDiagnostics([string]$Sc) {
    $debug = Invoke-Native -File $DebugLoader -Arguments @($Sc)
    Write-Host "---- debug loader (exit $($debug.Code))"
    Write-Host $debug.Stdout
    Write-Host $debug.Stderr
}

if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne "Arm64") {
    Fail "this test requires a native ARM64 Windows runner"
}
Pass "native ARM64 host"

Copy-Item "$env:WINDIR\System32\ntdll.dll" (Join-Path $OutDir "ntdll-arm64.dll")

$fixture = Join-Path $OutDir "hello_arm64_tls.exe"
$compiled = Invoke-Native -File "zig" -Arguments @(
    "cc", "-target", "aarch64-windows-gnu", "-O2",
    "-o", $fixture, "testdata/pe/hello_arm64.c"
)
if ($compiled.Code -ne 0) {
    Write-Host $compiled.Stdout
    Write-Host $compiled.Stderr
    Fail "compile ARM64 TLS fixture"
}
Pass "compile ARM64 TLS fixture"

$sc = Join-Path $OutDir "hello_arm64_tls.sc"
$generated = Invoke-Native -File $Generator -Arguments @($fixture, $sc)
if ($generated.Code -ne 0) {
    Write-Host $generated.Stdout
    Write-Host $generated.Stderr
    Fail "generate ARM64 shellcode"
}
Pass "generate ARM64 shellcode"

$ran = Invoke-Native -File $Runner -Arguments @($sc)
if ($ran.Code -ne 0) {
    Show-DebugDiagnostics $sc
    Fail "execute ARM64 shellcode (exit $($ran.Code))"
}
if (-not $ran.Stdout.Contains("hello arm64 tls=8")) {
    Write-Host $ran.Stdout
    Write-Host $ran.Stderr
    Show-DebugDiagnostics $sc
    Fail "ARM64 TLS output mismatch"
}
if (-not $ran.Stderr.Contains("preferred image base unavailable for relocation test")) {
    Write-Host $ran.Stdout
    Write-Host $ran.Stderr
    Show-DebugDiagnostics $sc
    Fail "ARM64 relocation rebase path was not exercised"
}
Pass "ARM64 TLS and relocation runtime"

Write-Host "All Windows ARM64 tests passed."

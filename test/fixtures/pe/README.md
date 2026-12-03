# PE fixtures

`testdata/pe/test_pe.c` is the shared Windows TLS fixture. Test scripts
cross-compile it for x86, x86_64, and ARM64, then run the generated shellcode
with the matching native runner.

`testdata/rusthello32.exe` and `testdata/rusthello64.exe` remain checked-in
PE32 / PE32+ inputs for generator and envelope tests on hosts without a
Windows C toolchain. They are not used for Windows TLS execution tests.

Tests must not modify these files. Mixed-mode .NET fixtures are produced by
copying a generated assembly and patching its export data directory; see
`test/tools/mutate_mixed.py`.

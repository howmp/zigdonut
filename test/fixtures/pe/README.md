# PE fixtures

`testdata/rusthello32.exe` and `testdata/rusthello64.exe` are small Rust
console programs (PE32 / PE32+) used by the PE loader tests. They are checked
in so the Linux generator tests can run without a Windows toolchain.

Tests must not modify these files. Mixed-mode .NET fixtures are produced by
copying a generated assembly and patching its export data directory; see
`test/tools/mutate_mixed.py`.

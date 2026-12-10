$ErrorActionPreference = 'Stop'
cargo build -p bootloader-uefi --target x86_64-unknown-uefi
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo build -p egl-kernel --target x86_64-unknown-none
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python .\scripts\pack_egl.py .\target\x86_64-unknown-none\debug\egl-kernel .\target\egl\KERNEL.EGL
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

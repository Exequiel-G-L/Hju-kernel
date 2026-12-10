param([Parameter(Mandatory=$true)][string]$OvmfCode, [Parameter(Mandatory=$true)][string]$OvmfVars)
$ErrorActionPreference = 'Stop'
$esp = Join-Path $PSScriptRoot '..\target\esp'
New-Item -ItemType Directory -Force -Path (Join-Path $esp 'EFI\BOOT') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $esp 'EFI\EGL') | Out-Null
Copy-Item (Join-Path $PSScriptRoot '..\target\x86_64-unknown-uefi\debug\bootloader-uefi.efi') (Join-Path $esp 'EFI\BOOT\BOOTX64.EFI') -Force
Copy-Item (Join-Path $PSScriptRoot '..\target\egl\KERNEL.EGL') (Join-Path $esp 'EFI\EGL\KERNEL.EGL') -Force
qemu-system-x86_64 -machine q35 -m 512M -drive "if=pflash,format=raw,readonly=on,file=$OvmfCode" -drive "if=pflash,format=raw,file=$OvmfVars" -drive "format=raw,file=fat:rw:$esp" -serial stdio -net none

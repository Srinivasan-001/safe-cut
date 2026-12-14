<#
  SAFE-CUT M1: build on Windows, copy to the QNX VMware target, optionally run
  the M1 acceptance check and compare the kernel-derived graph with the
  declared topology.

  Usage (from the repository root):
    powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 [-Target <target-ip>] [-Run]
#>
param(
    [string]$Target = "192.168.142.128",
    [string]$User   = "qnxuser",
    [string]$Dir    = "/data/home/qnxuser/safecut",
    [string]$Sdp    = "$env:USERPROFILE\qnx800",
    [string]$Key    = "$env:USERPROFILE\.ssh\safecut_qnx",
    [string]$KnownHosts = "$env:USERPROFILE\qnxprojects\targets\vmware-qnx800-x86_64\local\ssh-ident",
    [string]$Check = "m2_check.sh",
    [switch]$Run
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Windows OpenSSH + the VMware NAT adapter corrupt the default umac/etm MAC
# ("Corrupted MAC on input"); hmac-sha2-256 works. BatchMode: never prompt.
$sshOpts = @("-i", $Key, "-o", "BatchMode=yes", "-o", "MACs=hmac-sha2-256",
             "-o", "UserKnownHostsFile=$KnownHosts", "-o", "ConnectTimeout=10")
function ssh { & ssh.exe @sshOpts @args }
function scp { & scp.exe @sshOpts @args }

Write-Host "== build"
cmd /c "call `"$Sdp\qnxsdp-env.bat`" >nul && make"
if ($LASTEXITCODE -ne 0) { throw "build failed" }

$dest = "$User@$Target"
Write-Host "== copy to ${dest}:$Dir"
ssh $dest "mkdir -p $Dir"
if ($LASTEXITCODE -ne 0) { throw "ssh failed" }
$files = @(Get-ChildItem build -File | Where-Object { $_.Extension -eq "" } | ForEach-Object { $_.FullName }) +
         @(Get-ChildItem scripts -Filter *.sh | ForEach-Object { $_.FullName })
& scp.exe @sshOpts @files "${dest}:$Dir/"
if ($LASTEXITCODE -ne 0) { throw "scp failed" }
ssh $dest "chmod +x $Dir/*"

if ($Run) {
    Write-Host "== run $Check on target"
    ssh $dest "$Dir/$Check"
    $checkRc = $LASTEXITCODE
    New-Item -ItemType Directory -Force results | Out-Null
    Remove-Item results\* -ErrorAction SilentlyContinue
    scp "${dest}:$Dir/results/*" results/
    $diffRc = 0
    if (Test-Path results\graph_collected.json) {
        Write-Host "== graph conformance (declared vs kernel-derived)"
        python host\graph_diff.py config\topology.json results\graph_collected.json
        $diffRc = $LASTEXITCODE
    }
    if ($checkRc -ne 0 -or $diffRc -ne 0) { Write-Host "$Check FAILED"; exit 1 }
    Write-Host "$Check PASSED"
}

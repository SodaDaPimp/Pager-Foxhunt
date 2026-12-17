# Foxhunt by SodaDaPimp
# Installs Foxhunt on the WiFi Pineapple Pager over SSH.
# Plug the Pager into this PC with USB-C, then run (from this folder):
#   powershell -ExecutionPolicy Bypass -File .\deploy.ps1
# Type the Pager's root password when ssh asks. One connection, no scp/sftp needed.
param(
    [string]$PagerHost = "172.16.52.1",
    [string]$User = "root"
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$files = @(
    "payloads/user/reconnaissance/foxhunt/payload.sh",
    "payloads/user/reconnaissance/foxhunt_setup/payload.sh",
    "payloads/recon/access_point/foxhunt/payload.sh",
    "payloads/recon/client/foxhunt/payload.sh"
)

# Build one shell script that writes every file (Unix line endings) and marks it executable.
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append("set -e`n")
[void]$sb.Append('BASE="/root/payloads"; [ -d "/root/payloads" ] || { [ -d "/mmc/root/payloads" ] && BASE="/mmc/root/payloads"; }' + "`n")
foreach ($f in $files) {
    $text = [IO.File]::ReadAllText((Join-Path $here $f)) -replace "`r", ""
    if ($text -match "FOXHUNT_EOF") { throw "Marker text found inside $f" }
    $rel = $f.Substring("payloads/".Length)
    $dir = $rel.Substring(0, $rel.LastIndexOf("/"))
    [void]$sb.Append("mkdir -p `"`$BASE/$dir`"`n")
    [void]$sb.Append("cat > `"`$BASE/$rel`" <<'FOXHUNT_EOF'`n")
    [void]$sb.Append($text)
    if (-not $text.EndsWith("`n")) { [void]$sb.Append("`n") }
    [void]$sb.Append("FOXHUNT_EOF`n")
    [void]$sb.Append("chmod +x `"`$BASE/$rel`"`n")
    [void]$sb.Append("echo `"  installed `$BASE/$rel`"`n")
}
[void]$sb.Append('echo "Foxhunt (by SodaDaPimp) is on the Pager. Next: Payloads > reconnaissance > Foxhunt Setup"' + "`n")
$script = $sb.ToString()

# Keep the text plain ASCII so no Windows code page can garble it.
if ($script -match '[^\x00-\x7F]') { throw "A payload file has non-ASCII characters; remove them first." }
# When Windows uses UTF-8 system-wide, Windows PowerShell puts a UTF-8 byte-order mark in front of
# text piped to a program (it follows the console's input encoding). The Pager's shell would read
# that mark as part of the first command, so send bare bytes instead.
$plain = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = $plain
$oldIn = $null
try { $oldIn = [Console]::InputEncoding; [Console]::InputEncoding = $plain } catch { }

Write-Host "Connecting to $User@$PagerHost - type the Pager's root password when asked."
try {
    $script | ssh "$User@$PagerHost" "tr -d '\r' | sh"
    $code = $LASTEXITCODE
} finally {
    if ($oldIn) { try { [Console]::InputEncoding = $oldIn } catch { } }
}
if ($code -ne 0) { throw "Install failed (ssh exit code $code)." }

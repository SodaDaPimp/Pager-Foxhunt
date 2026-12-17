# Foxhunt by SodaDaPimp - deploy.ps1 check.
# Checks deploy.ps1 without a Pager. It sends the install script through the same PowerShell pipe
# deploy.ps1 uses, but into Git Bash instead of ssh, installs into a temp folder, and compares files.
# Run from the Foxhunt folder:  powershell -ExecutionPolicy Bypass -File .\tests\deploy_check.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$bash = "C:\Program Files\Git\bin\bash.exe"
if (-not (Test-Path $bash)) { throw "Git Bash not found at $bash" }
function To-Unix([string]$p) { "/" + $p.Substring(0, 1).ToLower() + ($p.Substring(2) -replace '\\', '/') }

$work = Join-Path ([IO.Path]::GetTempPath()) ("foxhunt_deploy_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory $work | Out-Null
try {
    Copy-Item -Recurse (Join-Path $root "payloads") $work
    $src = [IO.File]::ReadAllText((Join-Path $root "deploy.ps1"))
    $old = '$script | ssh "$User@$PagerHost" "tr -d ''\r'' | sh"'
    if (-not $src.Contains($old)) { throw "deploy.ps1 no longer has the expected ssh line; update this check." }
    $cap = (To-Unix $work) + "/captured.sh"
    $new = '$script | & "' + $bash + '" -c "tr -d ''\r'' > ''' + $cap + '''"'
    [IO.File]::WriteAllText((Join-Path $work "deploy.ps1"), $src.Replace($old, $new))

    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $work "deploy.ps1") | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "deploy.ps1 failed" }

    $check = @'
w=$1; src=$2; fails=0
if [ "$(head -c 3 "$w/captured.sh" | od -An -tx1 | tr -d ' ')" = "efbbbf" ]; then echo "FAIL script starts with a byte-order mark"; fails=1; else echo "ok   no byte-order mark"; fi
mkdir -p "$w/pager/root/payloads"
sed "2s#.*#BASE=\"$w/pager/root/payloads\"#" "$w/captured.sh" > "$w/run.sh"
if sh "$w/run.sh" > "$w/install.txt" 2>&1; then echo "ok   install script ran"; else echo "FAIL install script failed"; fails=1; fi
if grep -qv -e '^  installed ' -e '^Foxhunt (by SodaDaPimp) is on the Pager' "$w/install.txt"; then echo "FAIL unexpected output:"; grep -v '^  installed ' "$w/install.txt"; fails=1; fi
for f in user/reconnaissance/foxhunt/payload.sh user/reconnaissance/foxhunt_setup/payload.sh recon/access_point/foxhunt/payload.sh recon/client/foxhunt/payload.sh; do
    if cmp -s "$src/payloads/$f" "$w/pager/root/payloads/$f"; then echo "ok   $f arrives unchanged"; else echo "FAIL $f differs"; fails=1; fi
    [ -x "$w/pager/root/payloads/$f" ] || { echo "FAIL $f is not executable"; fails=1; }
done
exit $fails
'@
    [IO.File]::WriteAllText((Join-Path $work "check.sh"), $check.Replace("`r", ""))
    & $bash (Join-Path $work "check.sh") (To-Unix $work) (To-Unix $root)
    if ($LASTEXITCODE -ne 0) { throw "deploy check failed" }
    Write-Host "deploy.ps1 check passed"
} finally {
    Remove-Item -Recurse -Force $work
}

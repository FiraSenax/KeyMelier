param([ValidateSet('upgrade','recovery')][string]$Scenario = 'upgrade')
. "$PSScriptRoot/window.ps1"
$spec = Get-Content tests/installed/inputs.json -Raw | ConvertFrom-Json
$root = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString())
$install = Join-Path $root 'app'
$exe = Join-Path $install 'KeyMelier.exe'
$env:USERPROFILE = Join-Path $root 'profile'
$env:HOME = $env:USERPROFILE
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--force-renderer-accessibility'
$data = Join-Path $env:USERPROFILE 'keymelier'
New-Item -Type Directory $data -Force | Out-Null
Copy-Item tests/fixtures/compat/v1.8.8/history.json,tests/fixtures/compat/v1.8.8/settings.json $data
function Signature($file) {
    if ((Get-AuthenticodeSignature $file).Status -ne 'Valid') {throw "Signature check failed for $file"}
}
function Install($stage) {
    $setup = (Resolve-Path "$stage/KeyMelier-Windows-Setup.exe").Path
    Signature $setup
    if ((Get-FileHash $setup).Hash -ne $spec.$stage.installer) {throw 'Installer disagrees with signed checksums'}
    $proc = Start-Process -FilePath $setup -ArgumentList ('/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR="' + $install + '"') -Wait -PassThru
    if ($proc.ExitCode -ne 0) {throw 'Installer failed'}
    Signature $exe
    Signature (Join-Path $install 'unins000.exe')
    $info = Get-Content (Join-Path $install '_internal/data/build.json') -Raw | ConvertFrom-Json
    if (!$info.signed -or $info.modified -or $info.commit -cne $spec.$stage.commit) {throw 'Wrong installed build'}
    if ($stage -eq 'candidate' -and $info.release_tag -cne $spec.candidate.tag) {throw 'Unexpected candidate tag'}
    Write-Host "$stage $($spec.$stage.tag) $($info.commit), signatures and digest verified"
}
if ($Scenario -eq 'recovery') {
    Install candidate
    python tests/installed/native_recovery.py $exe
    if ($LASTEXITCODE -ne 0) {throw 'Native store test failed'}
    return
}
Install stable
Check-App baseline
Install candidate
Check-App upgrade
Check-App restart
$saved = @{}
foreach ($file in 'settings.json','history.json','history.encrypted') {
    $saved[$file] = (Get-FileHash (Join-Path $data $file)).Hash
}
Check-App unavailable
foreach ($file in $saved.Keys) {
    if ((Get-FileHash (Join-Path $data $file)).Hash -ne $saved[$file]) {throw "Changed while store unavailable: $file"}
}
Write-Host 'Profile files retained byte-for-byte during store unavailability'
Check-App recovery

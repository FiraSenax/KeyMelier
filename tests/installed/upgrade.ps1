# Disposable hosted runners only. Fixture and app installation share no user files.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {throw 'Disposable runner required'}
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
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
function Check-App($stage) {
    $unavailable = $stage -eq 'unavailable'
    if ($unavailable) { $env:PYTHON_KEYRING_BACKEND = 'keyring.backends.fail.Keyring' }
    try {
        $process = Start-Process -FilePath $exe -PassThru
    } finally {
        if ($unavailable) {Remove-Item Env:PYTHON_KEYRING_BACKEND}
    }
    try {
        $ready = $false
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $count = 0
        while ($clock.Elapsed.TotalSeconds -lt 65) {
            Start-Sleep -Milliseconds 650
            $process.Refresh()
            if ($process.HasExited) {throw "Early exit $($process.ExitCode)"}
            if (!$process.MainWindowHandle.ToInt64()) {continue}
            $window = [Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
            $nodes = $window.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)
            $count = $nodes.Count
            foreach ($node in $nodes) {
                $name = $node.Current.Name
                if ($name -like '*Everyday key*') {
                    if ($unavailable) {throw 'History displayed while store was unavailable'}
                    $ready = $true
                }
                if ($unavailable -and $name -like '*Der Verlauf konnte nicht*') {$ready = $true}
            }
            if ($ready) {break}
        }
        if (!$ready) {throw "Fixture label not observed in the app ($count elements)"}
        if ($unavailable) { Write-Host 'Observed the credential store warning in the installed app with an unavailable backend' }
        else { Write-Host "$stage loaded a saved label in the real UI" }
        if (!$process.CloseMainWindow() -or !$process.WaitForExit(20000)) {throw 'App close failed'}
        if ($process.ExitCode -ne 0) {throw 'App exit failed'}
    } finally {
        if (!$process.HasExited) {$process.Kill()}
    }
    python tests/installed/check_profile.py
    if ($LASTEXITCODE -ne 0) {throw 'Profile check failed'}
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

# Disposable hosted runners only. Fixture and app installation share no user files.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {throw 'Disposable runner required'}
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
function Check-App($stage) {
    $unavailable = $stage -eq 'unavailable'
    $warning = $unavailable -or $stage -eq 'missing'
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
                    if ($warning) {throw 'History displayed while decryption unavailable'}
                    $ready = $true
                }
                if ($warning -and $name -like '*Der Verlauf konnte nicht*') {$ready = $true}
            }
            if ($ready) {break}
        }
        if (!$ready) {throw "Fixture label not observed in the app ($count elements)"}
        if ($warning) { Write-Host "Observed the history warning in the installed app ($stage)" }
        else { Write-Host "$stage loaded a saved label in the real UI" }
        if (!$process.CloseMainWindow() -or !$process.WaitForExit(20000)) {throw 'App close failed'}
        if ($process.ExitCode -ne 0) {throw 'App exit failed'}
    } finally {
        if (!$process.HasExited) {$process.Kill()}
    }
    if ($stage -eq 'missing') {return}
    python tests/installed/check_profile.py
    if ($LASTEXITCODE -ne 0) {throw 'Profile check failed'}
}

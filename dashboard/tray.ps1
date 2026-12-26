$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$icon = New-Object System.Windows.Forms.NotifyIcon
$icon.Icon = [System.Drawing.SystemIcons]::Shield
$icon.Text = 'Veil dashboard'
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$show = { Start-Process -FilePath $env:VEIL_UI_URL }
$null = $menu.Items.Add('Open Veil', $null, $show)
$null = $menu.Items.Add('Close dashboard', $null, { [System.Windows.Forms.Application]::Exit() })
$icon.ContextMenuStrip = $menu
$icon.add_DoubleClick($show)
$icon.Visible = $true
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 2000
$timer.add_Tick({
    if (-not (Get-Process -Id $env:VEIL_UI_PID -ErrorAction SilentlyContinue)) {
        [System.Windows.Forms.Application]::Exit()
    }
})
$timer.Start()
try { [System.Windows.Forms.Application]::Run() }
finally { $icon.Visible = $false; $icon.Dispose(); $timer.Dispose(); $menu.Dispose() }

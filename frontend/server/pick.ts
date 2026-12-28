import { execFile } from 'node:child_process';

// Opens the Windows folder window on this laptop and returns the chosen path ('' if cancelled).
const script = `[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'Choose the project folder to scan'
$owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $true; Opacity = 0 }
$owner.Show()
$owner.Activate()
if ($dialog.ShowDialog($owner) -eq 'OK') { Write-Output $dialog.SelectedPath }`;

export const pickFolder = () => new Promise<string>((resolve, reject) => {
  execFile('powershell.exe', ['-NoProfile', '-STA', '-Command', script], { encoding: 'utf8' },
    (error, stdout) => (error ? reject(error) : resolve(stdout.trim())));
});

# Produce dist\CerTool.exe (eseguibile unico, senza installazione)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
& .\.venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --windowed `
    --name CerTool --paths src --icon assets\icon.ico `
    --exclude-module PySide6.QtNetwork `
    src\certool\__main__.py
if ($LASTEXITCODE -ne 0) { throw "Build fallita" }
Get-Item dist\CerTool.exe | Select-Object Name, @{n="MB";e={[math]::Round($_.Length/1MB,1)}}

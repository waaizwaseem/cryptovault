param(
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$project = $PSScriptRoot
$temporaryRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$buildDirectory = Join-Path $temporaryRoot ("cryptovault-" + [guid]::NewGuid().ToString("N"))

function Invoke-BuildCommand {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Build command failed with exit code $LASTEXITCODE."
    }
}

try {
    New-Item -ItemType Directory -Path $buildDirectory | Out-Null
    $environment = Join-Path $buildDirectory "venv"
    Invoke-BuildCommand $Python @("-m", "venv", $environment)
    $buildPython = Join-Path $environment "Scripts\python.exe"
    Invoke-BuildCommand $buildPython @("-m", "pip", "install", "-r", (Join-Path $project "requirements-build.txt"))
    Invoke-BuildCommand $buildPython @(
        "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--console",
        "--name", "CryptoVault", "--distpath", (Join-Path $project "dist"),
        "--workpath", (Join-Path $buildDirectory "work"),
        "--specpath", $buildDirectory, (Join-Path $project "cryptovault_final.py")
    )
    Write-Host "Executable created at dist\CryptoVault.exe"
}
finally {
    $resolved = [System.IO.Path]::GetFullPath($buildDirectory)
    $expectedParent = [System.IO.Path]::GetFullPath($temporaryRoot).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
    if ([System.IO.Path]::GetDirectoryName($resolved) -eq $expectedParent -and
        [System.IO.Path]::GetFileName($resolved) -match '^cryptovault-[0-9a-f]{32}$' -and
        (Test-Path -LiteralPath $resolved)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}

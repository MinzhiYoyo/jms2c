[CmdletBinding()]
param(
    [string]$Version = 'v1.0.1',
    [string]$OutputDir = 'Release'
)

$ErrorActionPreference = 'Stop'

$Root = Split-Path -Parent $PSScriptRoot
$OutRoot = if ([IO.Path]::IsPathRooted($OutputDir)) { $OutputDir } else { Join-Path $Root $OutputDir }

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw 'go is required.'
}

$targets = @(
    @{ OS = 'windows'; Arch = 'amd64'; Ext = '.exe' },
    @{ OS = 'linux';   Arch = 'amd64'; Ext = '' },
    @{ OS = 'linux';   Arch = 'arm64'; Ext = '' }
)

New-Item -ItemType Directory -Force -Path $OutRoot | Out-Null
$sums = New-Object System.Collections.Generic.List[string]

$oldGOOS = $env:GOOS
$oldGOARCH = $env:GOARCH
$oldCGO = $env:CGO_ENABLED
try {
    foreach ($target in $targets) {
        $name = "jms2c-$Version-$($target.OS)-$($target.Arch)"
        $dir = Join-Path $OutRoot $name
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $dir | Out-Null

        $exe = Join-Path $dir ("jms2c" + $target.Ext)
        $env:CGO_ENABLED = '0'
        $env:GOOS = $target.OS
        $env:GOARCH = $target.Arch

        Write-Host ("== build {0}/{1} ==" -f $target.OS, $target.Arch) -ForegroundColor Cyan
        Push-Location $Root
        try {
            & go build -trimpath -ldflags "-s -w -X main.appVersion=$Version" -o $exe .
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed for $($target.OS)/$($target.Arch): exit $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }

        foreach ($item in @('README.md', 'LICENSE', 'config.yaml')) {
            Copy-Item -LiteralPath (Join-Path $Root $item) -Destination $dir -Force
        }
        Copy-Item -LiteralPath (Join-Path $Root 'packaging') -Destination $dir -Recurse -Force

        $zip = Join-Path $OutRoot "$name.zip"
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        Compress-Archive -Path (Join-Path $dir '*') -DestinationPath $zip -CompressionLevel Optimal
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        $sums.Add("$hash  $name.zip")
        Write-Host ("   {0} ({1:N0} bytes)" -f $zip, (Get-Item -LiteralPath $zip).Length) -ForegroundColor Green
    }
}
finally {
    $env:GOOS = $oldGOOS
    $env:GOARCH = $oldGOARCH
    $env:CGO_ENABLED = $oldCGO
}

$sumFile = Join-Path $OutRoot 'SHA256SUMS.txt'
[IO.File]::WriteAllText($sumFile, (($sums -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
Write-Host ''
Write-Host "Packages: $OutRoot" -ForegroundColor Green
Write-Host "Checksums: $sumFile" -ForegroundColor Green
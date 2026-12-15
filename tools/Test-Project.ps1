$ErrorActionPreference = 'Stop'
$module = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../go-onec'))
Push-Location $module
try {
    $unformatted = & gofmt -l .
    if ($LASTEXITCODE) { throw 'gofmt failed' }
    if ($unformatted) { throw "Unformatted Go files:`n$($unformatted -join "`n")" }
    & go test ./...
    if ($LASTEXITCODE) { throw 'Active tests failed' }
    & go vet ./...
    if ($LASTEXITCODE) { throw 'Vet failed' }
    & go build ./...
    if ($LASTEXITCODE) { throw 'Module build failed' }
    $taskBinary = if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { 'bin/onec.exe' } else { 'bin/onec' }
    & go build -trimpath -buildvcs=false -o $taskBinary ./cmd/onec
    if ($LASTEXITCODE) { throw 'CLI build failed' }
} finally { Pop-Location }

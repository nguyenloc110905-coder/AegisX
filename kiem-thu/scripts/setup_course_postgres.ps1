param([string]$Distro = 'Ubuntu-24.04', [string]$LinuxUser = 'aegisx-test')
$ErrorActionPreference = 'Stop'
# Fresh-machine helper only. Never replace an existing URL/container.
$labRoot = Split-Path $PSScriptRoot -Parent
$pgFolder = Join-Path $labRoot 'work/postgres'
$urlPath = Join-Path $pgFolder 'url.txt'
if (Test-Path -LiteralPath $urlPath) { throw 'Test URL already exists; preserve the existing environment.' }
$containerName = 'aegisx-course-pg17'
$existing = & docker container ls -a --filter "name=^/$containerName$" --format '{{.Names}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker is unavailable' }
if ($existing) { throw 'Course container already exists; inspect it before reusing.' }
$routeText = & wsl -d $Distro -u $LinuxUser -- ip route show default
if ($LASTEXITCODE -ne 0 -or $routeText -notmatch 'default via (\d+\.\d+\.\d+\.\d+)') { throw 'Cannot resolve WSL gateway' }
$gateway = $Matches[1]
if ($gateway -notmatch '^(172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|10\.)') { throw 'Expected a private WSL gateway' }
$testPassword = [Guid]::NewGuid().ToString('N')
New-Item -ItemType Directory -Path $pgFolder -Force | Out-Null
$envPath = Join-Path $pgFolder 'course-container.env'
@("POSTGRES_USER=aegisx_qa", "POSTGRES_DB=aegisx_test", "POSTGRES_PASSWORD=$testPassword") | Set-Content -Encoding Ascii -LiteralPath $envPath
& docker run -d --name $containerName --memory 512m --env-file $envPath --publish "${gateway}:55432:5432" postgres:17-alpine
if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL startup failed; inspect container before retrying' }
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    & docker exec $containerName pg_isready -U aegisx_qa -d aegisx_test | Out-Null
    if ($LASTEXITCODE -eq 0) { break }
    Start-Sleep -Seconds 1
}
if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL did not become ready' }
"postgresql+asyncpg://aegisx_qa:${testPassword}@${gateway}:55432/aegisx_test" | Set-Content -Encoding Ascii -LiteralPath $urlPath
Write-Output "Prepared dedicated test container $containerName; URL stored under ignored work/postgres."

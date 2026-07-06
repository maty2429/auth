param(
    [switch]$Full,
    [switch]$Integration
)

$ErrorActionPreference = "Stop"

function Step($Name, $Command) {
    Write-Host ""
    Write-Host "==> $Name"
    & $Command
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

Step "go mod verify" { go mod verify }

Write-Host ""
Write-Host "==> gofmt check"
$unformatted = gofmt -l cmd internal scripts
if ($unformatted) {
    Write-Host "Archivos sin gofmt:"
    $unformatted
    exit 1
}

Step "go vet ./..." { go vet ./... }
Step "go test ./..." { go test ./... }

if ($Full) {
    $lint = Get-Command golangci-lint -ErrorAction SilentlyContinue
    if (-not $lint) {
        Write-Host ""
        Write-Host "golangci-lint no esta instalado; omitiendo lint completo."
        Write-Host "Instalalo y vuelve a correr: .\scripts\check.ps1 -Full"
    } else {
        Step "golangci-lint run ./..." { golangci-lint run ./... }
    }
}

if ($Integration) {
    Step "docker compose up" { docker compose up -d postgres-test redis }
    $env:AUTH_TEST_DATABASE_URL = "postgres://auth_test_user:auth_test_password@localhost:55432/auth_test_db?sslmode=disable"
    $env:AUTH_TEST_REDIS_ADDR = "localhost:6379"
    $env:AUTH_TEST_REDIS_PASSWORD = "redis_password_dev"
    $env:AUTH_TEST_REDIS_DB = "15"
    Step "go test integration" { go test -tags=integration -count=1 ./internal/integration }
}

Write-Host ""
Write-Host "Checks OK"

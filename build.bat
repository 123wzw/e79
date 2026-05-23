@echo off
echo Building Go backend...

go mod download
if errorlevel 1 (
    echo Failed to download dependencies
    exit /b 1
)

go build -ldflags="-s -w" -o server.exe ./cmd/server
if errorlevel 1 (
    echo Build failed
    exit /b 1
)

echo Build successful! server.exe created.
pause

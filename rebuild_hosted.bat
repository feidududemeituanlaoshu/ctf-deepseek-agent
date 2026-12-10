@echo off
setlocal
cd /d "%~dp0"

echo [1/4] Checking Docker Desktop...
docker info >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker Desktop is not running. Please open Docker Desktop first, then re-run this script.
    pause
    exit /b 1
)

echo [2/4] Building production image naiwa-hosted:latest ...
docker build --platform linux/amd64 -t naiwa-hosted:latest -f docker/hosted/Dockerfile.naiwa .
if errorlevel 1 exit /b 1

echo [3/4] Smoke-testing container imports and exporting naiwa-hosted.tar ...
docker run --rm --entrypoint python3 naiwa-hosted:latest -c "import run_tsecbench, paramiko, pymysql, psycopg2, pymongo, redis, ldap3; print('CHAMPIONSHIP_CONTAINER_OK')"
if errorlevel 1 exit /b 1
docker save -o naiwa-hosted.tar naiwa-hosted:latest
if errorlevel 1 exit /b 1

echo [4/4] Building & exporting medium+hard test image naiwa-hosted-test.tar ...
docker build --platform linux/amd64 -t naiwa-hosted-test:latest -f docker/hosted/Dockerfile.naiwa-test .
if errorlevel 1 exit /b 1
docker save -o naiwa-hosted-test.tar naiwa-hosted-test:latest
if errorlevel 1 exit /b 1

echo.
echo [DONE] Export complete:
dir naiwa-hosted.tar naiwa-hosted-test.tar
pause

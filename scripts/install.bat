@echo off
REM CyberGuard Enterprise — One-command installer (Windows)
setlocal enabledelayedexpansion

echo CyberGuard Enterprise - Installer
echo ======================================

where docker >nul 2>nul
if %errorlevel% neq 0 (
    echo ERROR: Docker Desktop is required. Install from https://docs.docker.com/desktop/install/windows-install/
    exit /b 1
)

if not exist .env (
    echo Generating .env with secure random secrets...
    copy .env.example .env >nul

    REM Generate random hex strings using PowerShell
    for /f %%i in ('powershell -Command "[System.BitConverter]::ToString((New-Object byte[] 32 ^| %%{[void]([System.Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($_))}; $_)).Replace('-','').ToLower()"') do set SECRET_KEY=%%i
    for /f %%i in ('powershell -Command "[System.BitConverter]::ToString((New-Object byte[] 32 ^| %%{[void]([System.Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($_))}; $_)).Replace('-','').ToLower()"') do set JWT_SECRET=%%i
    for /f %%i in ('powershell -Command "[System.BitConverter]::ToString((New-Object byte[] 16 ^| %%{[void]([System.Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($_))}; $_)).Replace('-','').ToLower()"') do set PG_PASS=%%i
    for /f %%i in ('powershell -Command "[System.BitConverter]::ToString((New-Object byte[] 16 ^| %%{[void]([System.Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($_))}; $_)).Replace('-','').ToLower()"') do set REDIS_PASS=%%i
    for /f %%i in ('powershell -Command "[System.BitConverter]::ToString((New-Object byte[] 16 ^| %%{[void]([System.Security.Cryptography.RNGCryptoServiceProvider]::Create().GetBytes($_))}; $_)).Replace('-','').ToLower()"') do set MQ_PASS=%%i

    powershell -Command "(Get-Content .env) -replace 'SECRET_KEY=.*','SECRET_KEY=%SECRET_KEY%' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace 'JWT_SECRET=.*','JWT_SECRET=%JWT_SECRET%' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace 'POSTGRES_PASSWORD=.*','POSTGRES_PASSWORD=%PG_PASS%' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace 'REDIS_PASSWORD=.*','REDIS_PASSWORD=%REDIS_PASS%' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace 'RABBITMQ_PASS=.*','RABBITMQ_PASS=%MQ_PASS%' | Set-Content .env"

    REM The connection-string vars embed their own CHANGE_ME placeholder
    REM separately from the bare password vars above — update those too.
    powershell -Command "(Get-Content .env) -replace '^DATABASE_URL=.*','DATABASE_URL=postgresql+asyncpg://cyberguard:%PG_PASS%@postgres:5432/cyberguard' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace '^DATABASE_URL_SYNC=.*','DATABASE_URL_SYNC=postgresql://cyberguard:%PG_PASS%@postgres:5432/cyberguard' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace '^REDIS_URL=.*','REDIS_URL=redis://:%REDIS_PASS%@redis:6379/0' | Set-Content .env"
    powershell -Command "(Get-Content .env) -replace '^RABBITMQ_URL=.*','RABBITMQ_URL=amqp://cyberguard:%MQ_PASS%@rabbitmq:5672/' | Set-Content .env"

    echo .env created with random secrets.
    echo IMPORTANT: Edit .env now to add your SMTP, Stripe, and OpenAI keys.
    echo Press any key to continue once done...
    pause >nul
) else (
    echo .env already exists, skipping generation.
)

echo Building containers (this may take a few minutes)...
docker compose build

echo Starting services...
docker compose up -d postgres redis rabbitmq
echo Waiting for database to be ready...
timeout /t 10 /nobreak >nul

echo Running database migrations...
docker compose run --rm api alembic upgrade head

docker compose up -d

echo.
echo CyberGuard Enterprise is running!
echo ======================================
echo   Frontend:  http://localhost:3000
echo   API:       http://localhost:8000
echo   API Docs:  http://localhost:8000/api/docs
echo.
echo   Create your first account at http://localhost:3000/register
echo.
echo   View logs:    docker compose logs -f
echo   Stop:         docker compose down
pause

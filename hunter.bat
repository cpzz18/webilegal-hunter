@echo off
setlocal EnableExtensions

set "ROOT_DIR=%~dp0"
set "VENV_PY=%ROOT_DIR%.venv\Scripts\python.exe"
set "HUNTER=%ROOT_DIR%.venv\Scripts\judol-hunter.exe"

if "%~1"=="" goto :usage
set "CMD=%~1"
shift

if /I "%CMD%"=="help" goto :usage
if /I "%CMD%"=="install" goto :do_install

call :ensure_venv
if errorlevel 1 exit /b 1

if /I "%CMD%"=="dev" (
    "%HUNTER%" serve %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)
if /I "%CMD%"=="test" (
    "%VENV_PY%" -m pytest -v %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)
if /I "%CMD%"=="check-ai" (
    "%HUNTER%" check-ai
    exit /b %ERRORLEVEL%
)
if /I "%CMD%"=="scrape" (
    "%HUNTER%" scrape %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)
if /I "%CMD%"=="verify" (
    "%HUNTER%" verify %1 %2 %3 %4 %5 %6 %7 %8 %9
    exit /b %ERRORLEVEL%
)
if /I "%CMD%"=="merge-dry" (
    if "%~1"=="" (
        echo Pemakaian: hunter.bat merge-dry file_atau_folder [opsi...]
        exit /b 1
    )
    "%HUNTER%" merge %1 %2 %3 %4 %5 %6 %7 %8 %9 --dry-run
    exit /b %ERRORLEVEL%
)
if /I "%CMD%"=="merge-root" (
    if "%~1"=="" (
        echo Pemakaian: hunter.bat merge-root file_atau_folder [opsi...]
        exit /b 1
    )
    "%HUNTER%" merge %1 %2 %3 %4 %5 %6 %7 %8 %9 --dedup-root
    exit /b %ERRORLEVEL%
)

"%HUNTER%" %CMD% %1 %2 %3 %4 %5 %6 %7 %8 %9
exit /b %ERRORLEVEL%

:do_install
call :ensure_venv
exit /b %ERRORLEVEL%

:ensure_venv
if exist "%HUNTER%" exit /b 0
where py >nul 2>&1
if %ERRORLEVEL%==0 (
    py -3 -m venv "%ROOT_DIR%.venv"
) else (
    python -m venv "%ROOT_DIR%.venv"
)
if errorlevel 1 (
    echo Gagal membuat virtualenv .venv. Pastikan Python 3.11+ terpasang.
    exit /b 1
)
"%VENV_PY%" -m pip install --upgrade pip
"%VENV_PY%" -m pip install -e "%ROOT_DIR%.[dev]"
if errorlevel 1 exit /b 1
if not exist "%ROOT_DIR%.env" if exist "%ROOT_DIR%.env.example" copy "%ROOT_DIR%.env.example" "%ROOT_DIR%.env" >nul
exit /b 0

:usage
echo Pemakaian hunter.bat (Windows CMD / PowerShell):
echo   hunter.bat install
echo   hunter.bat dev
echo   hunter.bat check-ai
echo   hunter.bat test
echo   hunter.bat scrape
echo   hunter.bat verify
echo   hunter.bat merge kiriman_teman.xlsx [file2.csv folder_teman ...]
echo   hunter.bat merge-dry kiriman_teman.xlsx
echo   hunter.bat merge-root kiriman_teman.xlsx
exit /b 0

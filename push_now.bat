@echo off
title Pushing Code to Password-Analyser
color 0A

echo.
echo Pushing all code to: github.com/Pavithra-1977/Password-Analyser
echo.

cd /d "%~dp0"

git init
git add .
git commit -m "Add Password Analyzer Pro: web UI, CLI, analyzer, generator, SQLite DB"

git branch -M main
git remote remove origin 2>nul
git remote add origin https://github.com/Pavithra-1977/Password-Analyser.git

echo.
echo Pushing (force)...
git push -u origin main --force

echo.
if %ERRORLEVEL% EQU 0 (
    echo ============================================================
    echo   SUCCESS! All code pushed to:
    echo   https://github.com/Pavithra-1977/Password-Analyser
    echo ============================================================
    start https://github.com/Pavithra-1977/Password-Analyser
) else (
    echo Push failed - check authentication and try again.
)

echo.
pause

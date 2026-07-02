@echo off
title Pushing Password Analyzer to GitHub
color 0A

echo.
echo ========================================================
echo   Password Analyzer Pro - GitHub Push Script
echo ========================================================
echo.
echo STEP 1: First, create the GitHub repository:
echo.
echo   https://github.com/new
echo.
echo   Repository name : password-analyzer
echo   Description     : Professional password strength analyzer
echo   Visibility      : Public
echo   (Do NOT add README or .gitignore - leave all unchecked)
echo.
echo --------------------------------------------------------
echo.

start https://github.com/new

echo Opening GitHub in your browser...
echo.
pause

echo.
echo STEP 2: Setting up git and pushing...
echo.

cd /d "%~dp0"

git init
git add .
git commit -m "Initial commit: Password Analyzer Pro - Full web + CLI tool"

git branch -M main
git remote remove origin 2>nul
git remote add origin https://github.com/Pavithra-1977/password-analyzer.git

echo.
echo Pushing to GitHub...
git push -u origin main

echo.
if %ERRORLEVEL% EQU 0 (
    echo ========================================================
    echo   SUCCESS! Repository pushed to:
    echo   https://github.com/Pavithra-1977/password-analyzer
    echo ========================================================
    start https://github.com/Pavithra-1977/password-analyzer
) else (
    echo ========================================================
    echo   Push failed. Make sure:
    echo   1. You created the repo at https://github.com/new
    echo   2. You are logged in to git (run: git config --global user.name)
    echo   3. Try: git push -u origin main  (manually)
    echo ========================================================
)

echo.
pause

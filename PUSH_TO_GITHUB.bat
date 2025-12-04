@echo off
echo ========================================
echo  Pushing MentoV3 Audit to GitHub
echo ========================================
echo.

cd /d "%~dp0"

echo Current directory: %CD%
echo.

echo Attempting to push to GitHub...
echo Repository: https://github.com/erike123/SAudit.git
echo.

git push -u origin master

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================
    echo  SUCCESS! Push completed!
    echo ========================================
    echo.
    echo View your repository at:
    echo https://github.com/erike123/SAudit
    echo.
) else (
    echo.
    echo ========================================
    echo  Authentication Required
    echo ========================================
    echo.
    echo Please authenticate when prompted by Git.
    echo You may need to:
    echo   1. Enter your GitHub username
    echo   2. Use a Personal Access Token as password
    echo.
    echo Generate token at: https://github.com/settings/tokens
    echo.
)

pause

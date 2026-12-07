@echo off
setlocal
echo Building SmartDNS Android & TV APK...
where gradle >nul 2>&1
if %ERRORLEVEL%==0 (
    gradle assembleDebug
    goto :done
)
if exist "%~dp0gradlew.bat" (
    call "%~dp0gradlew.bat" assembleDebug
    goto :done
)
echo [INFO] Gradle not found in PATH.
echo Open this folder in Android Studio OR push to GitHub to build APK automatically via GitHub Actions.
:done
echo.
pause

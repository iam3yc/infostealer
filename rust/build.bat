@echo off
REM Requires rustup x86_64-pc-windows-msvc + MSVC Build Tools.
setlocal
cd /d "%~dp0"

cargo build --release || goto :err
echo.
echo Built: target\release\svcnotify.exe
echo Optional: strip debug info / add icon / sign with signtool.
goto :eof

:err
echo Build failed.
exit /b 1

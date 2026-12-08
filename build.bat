@echo off
REM Build a single-file, windowless executable.
REM Console variant (useful for debugging): drop --noconsole.

python -m pip install -r requirements.txt pyinstaller || goto :err

pyinstaller ^
  --onefile --noconsole --clean ^
  --name svcnotify ^
  --exclude-module tkinter ^
  --exclude-module unittest ^
  --exclude-module pydoc ^
  --exclude-module xmlrpc ^
  start.py || goto :err

echo.
echo Built: dist\svcnotify.exe
goto :eof

:err
echo Build failed.
exit /b 1

@echo off
cd /d "%~dp0"
where py >nul 2>nul && (py -3 app.py & goto end)
where python >nul 2>nul && (python app.py & goto end)
echo Python 3.12 or newer is needed. Get it from https://www.python.org
:end
pause

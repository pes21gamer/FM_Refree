@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ================================
echo  裁判针对某队  (FM27)
echo ================================
set /p TEAM=要针对的球队 ID（例如 679）:
if "%TEAM%"=="" goto nope
set /p LEVEL=力度 1=至少黄 2=从重 3=直接红+对手全免（默认 3）:
if "%LEVEL%"=="" set LEVEL=3
python referee_lab.py on --team-id %TEAM% --level %LEVEL%
pause
exit /b

:nope
echo 没输入球队 ID，退出。
pause
exit /b 1

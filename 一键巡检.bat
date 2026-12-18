@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PYTHONIOENCODING=utf-8"
set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%PY%" set "PY=python"
echo ============================================================
echo   NetInspect 0.3.8
echo   网络设备/服务器 · 只读巡检 —— by: K1nga7
echo   正在巡检全部启用设备，完成后自动打开报告...
echo ============================================================
echo.
"%PY%" -m netinspect run --open
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="2" echo [结果] 存在严重异常，请尽快打开报告查看。
if "%RC%"=="1" echo [结果] 存在告警，请打开报告查看。
if "%RC%"=="0" echo [结果] 巡检正常。
if "%RC%"=="3" echo [结果] 配置或凭据错误，请查看上方提示。
echo.
echo 按任意键关闭本窗口（报告已在浏览器中打开）...
pause >nul

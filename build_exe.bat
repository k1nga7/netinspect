@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PYTHONIOENCODING=utf-8"
echo ============================================================
echo   NetInspect 0.3.8 - 生成 Windows 可执行程序
echo   网络设备/服务器 · 只读巡检 —— by: K1nga7
echo   （如需同时生成 MSI 安装包，请运行 build_all.bat）
echo ============================================================
set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" "%~dp0build_exe.py" %*
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" (
  echo [失败] 打包未完成，请查看上方输出。
) else (
  echo [完成] 可执行程序位于 dist 目录。
)
echo.
pause
exit /b %RC%

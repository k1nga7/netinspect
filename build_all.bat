@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PYTHONIOENCODING=utf-8"
echo ============================================================
echo   NetInspect 0.3.8 - 生成便携目录版(zip)与 msi 安装包
echo   网络设备/服务器 · 只读巡检 —— by: K1nga7
echo ============================================================
set "PY64=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not exist "%PY64%" set "PY64=python"
set "PY32=%LOCALAPPDATA%\Programs\Python\Python312-32\python.exe"
if not exist "%PY32%" set "PY32=python"

echo.
echo [x64] 使用 64 位 Python 打包……
"%PY64%" "%~dp0build_exe.py" %*
if errorlevel 1 goto :fail
"%PY64%" "%~dp0build_msi.py"
if errorlevel 1 goto :fail

if /i "%PROCESSOR_ARCHITECTURE%"=="x86" goto :done
echo.
echo [x86] 使用 32 位 Python 打包（若未安装 32 位 Python 将按 64 位重复生成 x64）……
"%PY32%" -c "import struct,sys; sys.exit(0 if struct.calcsize('P')==4 else 2)"
if errorlevel 1 (
  echo [跳过] 未找到 32 位 Python 3.12，跳过 x86 安装包。可安装 32 位 Python 后单独运行 build_all.bat。
  goto :done
)
"%PY32%" "%~dp0build_exe.py" --no-install
if errorlevel 1 goto :fail
"%PY64%" "%~dp0build_msi.py" --dir "%~dp0dist\NetInspect-0.3.8-windows-x86"
if errorlevel 1 goto :fail

:done
echo.
echo [完成] 产物位于 dist 目录：
dir /b "%~dp0dist"
goto :end
:fail
echo.
echo [失败] 打包未完成，请查看上方输出。
:end
echo.
pause

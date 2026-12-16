@echo off
REM 双击启动：本地网页界面 http://127.0.0.1:8898/
REM 只绑 127.0.0.1，不监听外部，不需要管理员权限。
cd /d "%~dp0"
title IP Quality Tool - 8898
echo ============================================
echo  IP 线路质量对比工具（本地版 v1）
echo  界面: http://127.0.0.1:8898/
echo  数据: %~dp0data\
echo  关闭这个窗口即停止服务（测试也会停）。
echo ============================================
echo.
python "%~dp0app\server.py"
if errorlevel 1 (
  echo.
  echo 启动失败。请确认已安装 Python 3.9+ 并已加入 PATH。
  echo 检查命令: python --version
  pause
)

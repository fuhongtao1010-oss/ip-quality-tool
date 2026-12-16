@echo off
REM 后台静默启动（无控制台窗口），适合测 30 分钟以上。
REM 停止：运行 stop.bat，或任务管理器结束 pythonw.exe
cd /d "%~dp0"
start "" pythonw "%~dp0app\server.py"
echo 已在后台启动，请打开 http://127.0.0.1:8898/
ping -n 3 127.0.0.1 >nul

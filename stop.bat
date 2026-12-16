@echo off
REM 停止后台运行的服务（只结束本工具的 server.py，不动别的 python 进程）
cd /d "%~dp0"
powershell -NoProfile -Command "$p = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*ip-quality-tool*app\server.py*' -and $_.Name -like 'python*' }; if ($p) { $p | ForEach-Object { Write-Host ('停止 PID ' + $_.ProcessId); Stop-Process -Id $_.ProcessId -Force } } else { Write-Host '没有找到运行中的服务。' }"
ping -n 3 127.0.0.1 >nul

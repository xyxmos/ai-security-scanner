@echo off
chcp 65001 >nul
cls

echo.
echo ╔═══════════════════════════════════════════════════════════╗
echo ║                                                           ║
echo ║     🛡️  AI Security Scanner ^& Intrusion Detection 🛡️     ║
echo ║                                                           ║
echo ║     智能安全扫描与入侵检测系统                              ║
echo ║                                                           ║
echo ╚═══════════════════════════════════════════════════════════╝
echo.

REM 检查依赖
if not exist node_modules (
    echo ⚠️  未找到依赖，正在安装...
    call npm install
    echo.
)

echo 🚀 启动系统...
echo.

REM 启动系统
call npm start

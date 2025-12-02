@echo off
chcp 65001 >nul
title AI Security Scanner - 快速启动
color 0A

cd /d "%~dp0"

echo ========================================
echo   AI Security Scanner - 快速启动
echo ========================================
echo.

:: 检查Node.js
node --version >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ 未检测到 Node.js
    echo.
    echo 请先安装 Node.js: https://nodejs.org/
    echo.
    pause
    exit /b 1
)

echo ✓ 环境检查通过
echo.
echo 正在启动...
echo.

:: 启动应用
node src/index.js

:: 如果启动失败，显示错误信息
if %errorlevel% neq 0 (
    echo.
    echo ========================================
    echo   启动失败 - 错误代码: %errorlevel%
    echo ========================================
    echo.
    echo 可能的原因:
    echo 1. 依赖包未安装 - 请先运行 start-local.bat
    echo 2. src/index.js 文件错误
    echo 3. 端口被占用
    echo.
)

pause

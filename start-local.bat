@echo off
chcp 65001 >nul
title AI Security Scanner - 本地部署
color 0A

echo ========================================
echo   AI Security Scanner - 本地部署启动
echo ========================================
echo.
echo 启动时间: %date% %time%
echo 工作目录: %cd%
echo.

echo [1/3] 检查Node.js...
where node >nul 2>&1
if %errorlevel% neq 0 (
    color 0C
    echo.
    echo ❌ 未检测到Node.js，请先安装Node.js
    echo.
    echo 下载地址: https://nodejs.org/
    echo 推荐版本: LTS v18 或 v20
    echo.
    echo 安装完成后请重新运行此脚本
    echo.
    pause
    exit /b 1
)

echo ✓ Node.js 已安装
node --version
npm --version
echo.

echo [2/3] 安装依赖包...
echo 正在安装，首次运行可能需要几分钟，请耐心等待...
echo.

call npm install
if %errorlevel% neq 0 (
    color 0C
    echo.
    echo ❌ 依赖安装失败！
    echo.
    echo 可能的解决方案:
    echo 1. 检查网络连接
    echo 2. 尝试使用国内镜像:
    echo    npm config set registry https://registry.npmmirror.com
    echo 3. 以管理员身份运行此脚本
    echo.
    pause
    exit /b 1
)

echo.
echo ✓ 依赖安装完成
echo.

echo [3/3] 启动应用...
echo.
echo ========================================
echo   🛡️ AI Security Scanner 已启动!
echo ========================================
echo.
echo   Web管理界面: http://localhost:8080
echo   API端点: http://localhost:8080/api
echo.
echo   默认账号: admin
echo   默认密码: admin123
echo.
echo   按 Ctrl+C 停止服务
echo ========================================
echo.

node src/index.js

if %errorlevel% neq 0 (
    color 0C
    echo.
    echo ========================================
    echo   ❌ 应用启动失败！
    echo ========================================
    echo.
    echo 错误代码: %errorlevel%
    echo.
    echo 请检查:
    echo 1. src/index.js 文件是否存在
    echo 2. 查看上方错误信息
    echo 3. 检查 logs 目录中的日志文件
    echo.
    pause
    exit /b 1
)

pause

@echo off
chcp 65001 >nul
title 环境诊断检查
color 0B

echo ========================================
echo   环境诊断检查
echo ========================================
echo.

echo [检查1] 工作目录
echo 当前目录: %cd%
echo.

echo [检查2] Node.js 环境
where node >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ Node.js 未安装
    echo 请访问 https://nodejs.org/ 下载安装
) else (
    echo ✓ Node.js 已安装
    node --version
)
echo.

echo [检查3] npm 环境
where npm >nul 2>&1
if %errorlevel% neq 0 (
    echo ❌ npm 未安装
) else (
    echo ✓ npm 已安装
    npm --version
)
echo.

echo [检查4] 项目文件
if exist "package.json" (
    echo ✓ package.json 存在
) else (
    echo ❌ package.json 不存在
)

if exist "src\index.js" (
    echo ✓ src\index.js 存在
) else (
    echo ❌ src\index.js 不存在
)

if exist ".env" (
    echo ✓ .env 存在
) else (
    echo ⚠ .env 不存在（将使用默认配置）
)
echo.

echo [检查5] 必要目录
if exist "src" (
    echo ✓ src 目录存在
) else (
    echo ❌ src 目录不存在
)

if exist "data" (
    echo ✓ data 目录存在
) else (
    echo ⚠ data 目录不存在（将自动创建）
    mkdir data
)

if exist "logs" (
    echo ✓ logs 目录存在
) else (
    echo ⚠ logs 目录不存在（将自动创建）
    mkdir logs
)
echo.

echo [检查6] 端口占用情况
echo 检查端口 8080...
netstat -ano | findstr ":8080" >nul 2>&1
if %errorlevel% equ 0 (
    echo ⚠ 端口 8080 已被占用
    echo 占用进程:
    netstat -ano | findstr ":8080"
) else (
    echo ✓ 端口 8080 可用
)
echo.

echo 检查端口 3000...
netstat -ano | findstr ":3000" >nul 2>&1
if %errorlevel% equ 0 (
    echo ⚠ 端口 3000 已被占用
    echo 占用进程:
    netstat -ano | findstr ":3000"
) else (
    echo ✓ 端口 3000 可用
)
echo.

echo [检查7] node_modules 状态
if exist "node_modules" (
    echo ✓ node_modules 目录存在
    echo 提示: 如需重新安装依赖，请先删除此目录
) else (
    echo ⚠ node_modules 不存在（需要运行 npm install）
)
echo.

echo ========================================
echo   诊断完成！
echo ========================================
echo.
echo 如果以上检查都通过，可以运行 start-local.bat
echo 如有问题，请根据上述提示进行修复
echo.

pause

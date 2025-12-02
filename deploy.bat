@echo off
chcp 65001 >nul
echo ======================================
echo   AI Security Scanner 部署脚本
echo ======================================
echo.

REM 检查Node.js
where node >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
    echo ❌ 未找到 Node.js，请先安装 Node.js
    pause
    exit /b 1
)

echo ✓ Node.js 已安装
node -v
echo.

REM 安装依赖
echo 📦 安装依赖...
call npm install

if %ERRORLEVEL% NEQ 0 (
    echo ❌ 依赖安装失败
    pause
    exit /b 1
)

echo ✓ 依赖安装完成
echo.

REM 创建必要的目录
echo 📁 创建目录...
if not exist logs mkdir logs
if not exist data mkdir data

echo ✓ 目录创建完成
echo.

REM 检查环境变量
if not exist .env (
    echo ⚠️  未找到 .env 文件，从模板创建...
    copy .env.example .env
    echo ✓ 已创建 .env 文件，请根据需要修改配置
)

echo.
echo ======================================
echo   部署完成！
echo ======================================
echo.
echo 启动命令:
echo   npm start          - 启动完整系统
echo   npm run web        - 仅启动Web界面
echo   npm run scan       - 运行扫描工具
echo   npm run monitor    - 运行监控服务
echo.
echo 访问地址:
echo   Web界面: http://localhost:8080
echo   API接口: http://localhost:3000/api
echo.
pause

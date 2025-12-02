#!/bin/bash

echo "======================================"
echo "  AI Security Scanner 部署脚本"
echo "======================================"
echo ""

# 检查Node.js
if ! command -v node &> /dev/null; then
    echo "❌ 未找到 Node.js，请先安装 Node.js"
    exit 1
fi

echo "✓ Node.js 版本: $(node -v)"
echo ""

# 安装依赖
echo "📦 安装依赖..."
npm install

if [ $? -ne 0 ]; then
    echo "❌ 依赖安装失败"
    exit 1
fi

echo "✓ 依赖安装完成"
echo ""

# 创建必要的目录
echo "📁 创建目录..."
mkdir -p logs
mkdir -p data

echo "✓ 目录创建完成"
echo ""

# 检查环境变量
if [ ! -f .env ]; then
    echo "⚠️  未找到 .env 文件，从模板创建..."
    cp .env.example .env
    echo "✓ 已创建 .env 文件，请根据需要修改配置"
fi

echo ""
echo "======================================"
echo "  部署完成！"
echo "======================================"
echo ""
echo "启动命令:"
echo "  npm start          - 启动完整系统"
echo "  npm run web        - 仅启动Web界面"
echo "  npm run scan       - 运行扫描工具"
echo "  npm run monitor    - 运行监控服务"
echo ""
echo "访问地址:"
echo "  Web界面: http://localhost:8080"
echo "  API接口: http://localhost:3000/api"
echo ""

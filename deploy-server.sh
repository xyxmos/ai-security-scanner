#!/bin/bash
# AI Security Scanner - 服务器快速部署脚本
# 使用方法: 
#   1. 上传此脚本到服务器
#   2. chmod +x deploy-server.sh
#   3. ./deploy-server.sh

set -e

echo "=========================================="
echo "  AI Security Scanner - 服务器部署"
echo "=========================================="
echo

# 配置变量
PROJECT_DIR="/root/qqcloud_20251202094406"
CONTAINER_NAME="ai-security-scanner"
WEB_PORT="8080"
API_PORT="3000"

# 停止并删除旧容器
echo "[1/4] 停止旧容器..."
docker stop $CONTAINER_NAME 2>/dev/null || true
docker rm $CONTAINER_NAME 2>/dev/null || true

# 清理node_modules（避免缓存问题）
echo "[2/4] 清理缓存..."
rm -rf $PROJECT_DIR/node_modules
rm -rf $PROJECT_DIR/package-lock.json

# 启动新容器（使用Debian镜像，更快更稳定）
echo "[3/4] 启动新容器..."
docker run -d \
  --name $CONTAINER_NAME \
  --restart unless-stopped \
  -p $WEB_PORT:8080 \
  -p $API_PORT:3000 \
  -v $PROJECT_DIR:/app \
  -e NODE_ENV=production \
  -e PORT=$API_PORT \
  -e WEB_PORT=$WEB_PORT \
  -w /app \
  node:18 \
  bash -c 'npm install && node src/index.js'

echo
echo "[4/4] 等待应用启动..."
sleep 10

# 检查状态
echo
echo "=========================================="
echo "  部署状态检查"
echo "=========================================="
echo

echo "容器状态:"
docker ps | grep $CONTAINER_NAME || echo "❌ 容器未运行"

echo
echo "应用进程:"
docker exec $CONTAINER_NAME ps aux | grep node || echo "⏳ 正在安装依赖..."

echo
echo "最近日志:"
docker logs $CONTAINER_NAME 2>&1 | tail -10

echo
echo "=========================================="
echo "  访问信息"
echo "=========================================="
echo
echo "Web管理界面: http://$(curl -s ifconfig.me):$WEB_PORT/login.html"
echo "API端点: http://$(curl -s ifconfig.me):$WEB_PORT/api"
echo
echo "默认账号: admin"
echo "默认密码: Admin@123456"
echo
echo "=========================================="
echo "  常用命令"
echo "=========================================="
echo
echo "查看日志: docker logs $CONTAINER_NAME -f"
echo "重启应用: docker restart $CONTAINER_NAME"
echo "查看进程: docker exec $CONTAINER_NAME ps aux"
echo
echo "部署完成！"
echo "=========================================="

#!/bin/bash

# ====================================
# 服务器应用更新脚本
# ====================================

set -e

echo "======================================"
echo "  AI Security Scanner 更新脚本"
echo "======================================"
echo ""

# 颜色
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# 检查是否在服务器上
if [ ! -d "/opt/ai-security-scanner" ]; then
    echo "错误: 未找到应用目录"
    echo "此脚本应在服务器上运行"
    exit 1
fi

cd /opt/ai-security-scanner

echo "${GREEN}[1/5] 备份当前版本...${NC}"
BACKUP_DIR="backups/$(date +%Y%m%d_%H%M%S)"
mkdir -p $BACKUP_DIR
cp -r .env data logs $BACKUP_DIR/ 2>/dev/null || true
echo "✓ 备份完成: $BACKUP_DIR"

echo ""
echo "${GREEN}[2/5] 拉取最新代码...${NC}"
if [ -d ".git" ]; then
    git pull
    echo "✓ 代码已更新"
else
    echo "⚠️  未使用Git，请手动上传新代码"
    read -p "按回车继续..."
fi

echo ""
echo "${GREEN}[3/5] 更新依赖...${NC}"
npm install --production
echo "✓ 依赖已更新"

echo ""
echo "${GREEN}[4/5] 重启服务...${NC}"

# 检测使用的启动方式
if command -v pm2 &> /dev/null && pm2 list | grep -q "ai-security-scanner"; then
    echo "使用 PM2 重启..."
    pm2 restart ai-security-scanner
    pm2 save
    echo "✓ PM2 服务已重启"
    pm2 list
elif command -v docker-compose &> /dev/null && [ -f "docker-compose.yml" ]; then
    echo "使用 Docker 重启..."
    docker-compose down
    docker-compose up -d --build
    echo "✓ Docker 容器已重启"
    docker-compose ps
elif [ -f "app.pid" ]; then
    echo "使用直接运行方式重启..."
    kill $(cat app.pid) 2>/dev/null || true
    nohup node src/index.js > logs/app.log 2>&1 &
    echo $! > app.pid
    echo "✓ 应用已重启"
else
    echo "⚠️  未检测到运行中的服务，请手动启动"
fi

echo ""
echo "${GREEN}[5/5] 验证服务状态...${NC}"
sleep 3

# 健康检查
if curl -f http://localhost:8080/health > /dev/null 2>&1; then
    echo "✓ 服务健康检查通过"
else
    echo "⚠️  健康检查失败，请查看日志"
fi

echo ""
echo "======================================"
echo "${GREEN}  更新完成！${NC}"
echo "======================================"
echo ""
echo "查看日志: tail -f logs/combined.log"
echo "回滚版本: cp -r $BACKUP_DIR/* ./"
echo ""

# 🛡️ AI Security Scanner

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js Version](https://img.shields.io/badge/node-%3E%3D%2018.0.0-brightgreen)](https://nodejs.org/)
[![Docker](https://img.shields.io/badge/docker-%230db7ed.svg?logo=docker&logoColor=white)](https://www.docker.com/)

**企业级智能安全扫描与入侵检测系统**

[功能特性](#-功能特性) • [快速开始](#-快速开始) • [部署指南](#-部署指南) • [使用文档](#-使用文档) • [贡献指南](#-贡献指南)

</div>

---

## 📖 简介

AI Security Scanner 是一个功能强大的企业级安全监控平台，集成了智能扫描、入侵检测、威胁情报、资产管理等多项安全功能。采用现代化Web架构，提供直观的可视化界面和完整的API接口。

### 🎯 设计目标

- 🔒 **安全第一**: 完整的身份认证和权限控制
- 🚀 **易于使用**: 现代化UI设计，操作简单直观
- 🔧 **灵活部署**: 支持Docker、本地部署等多种方式
- 📊 **专业报告**: 提供详细的安全分析报告
- 🌐 **全面扫描**: 支持IP、域名、网段等多种目标

---

## ✨ 功能特性

### 🔐 身份认证系统
- ✅ **JWT Token认证** - 安全可靠的无状态认证
- ✅ **密码加密存储** - 使用bcrypt加密算法
- ✅ **防暴力破解** - 5次失败自动锁定30分钟
- ✅ **基于角色的访问控制** (RBAC)
- ✅ **审计日志** - 记录所有登录行为
- ✅ **美观登录页面** - 现代化UI设计

### 🔍 智能扫描功能
- ✅ **多种目标支持**
  - 单个IP地址: `192.168.1.1`
  - 域名扫描: `example.com` ⭐
  - IP范围: `192.168.1.1-10`
  - CIDR网段: `192.168.1.0/24`
- ✅ **DNS解析** - IPv4/IPv6双栈支持
- ✅ **端口扫描** - 快速识别开放端口
- ✅ **服务识别** - 自动识别运行的服务
- ✅ **漏洞检测** - 100+ 内置CVE漏洞库

### 🚨 增强告警系统
- ✅ **详细攻击源信息**
  - IP地址 + 主机名
  - 地理位置（国家/省份/城市）
  - GPS坐标
- ✅ **清晰目标信息**
  - 被攻击IP和端口
  - 服务类型识别
- ✅ **攻击模式识别**
  - 端口扫描
  - 暴力破解
  - DDoS攻击

### 🏢 企业级功能

#### 📦 资产管理
- 自动资产发现
- 资产指纹识别
- 风险评分系统
- 资产分组管理

#### 🐛 漏洞管理
- 100+ 内置漏洞库
- CVE编号关联
- 漏洞优先级排序
- 修复建议引擎

#### 🌍 威胁情报
- IP信誉查询
- 域名信誉查询
- 威胁情报订阅
- IOC管理

#### 📄 报告导出
- JSON格式
- CSV格式
- HTML专业报告

#### 📊 可视化大屏
- 实时攻击地图
- 威胁趋势图
- 安全态势评分
- 资产健康度

---

## 🚀 快速开始

### 环境要求

- **Node.js** >= 18.0.0
- **npm** >= 8.0.0
- **Docker** (可选，用于容器化部署)
- **nmap** (可选，用于高级扫描功能)

### 本地部署

#### Windows

```cmd
# 1. 克隆项目
git clone https://github.com/你的用户名/ai-security-scanner.git
cd ai-security-scanner

# 2. 安装依赖
npm install

# 3. 配置环境变量（可选）
copy .env.example .env
# 编辑 .env 文件修改配置

# 4. 启动应用
npm start

# 或使用便捷脚本
.\start-local.bat
```

#### Linux/macOS

```bash
# 1. 克隆项目
git clone https://github.com/你的用户名/ai-security-scanner.git
cd ai-security-scanner

# 2. 安装依赖
npm install

# 3. 配置环境变量（可选）
cp .env.example .env
# 编辑 .env 文件修改配置

# 4. 启动应用
npm start
```

### Docker 部署

#### 使用 Docker Compose（推荐）

```bash
# 1. 克隆项目
git clone https://github.com/你的用户名/ai-security-scanner.git
cd ai-security-scanner

# 2. 启动服务
docker-compose up -d

# 3. 查看日志
docker-compose logs -f
```

#### 使用 Docker Run

```bash
docker run -d \
  --name ai-security-scanner \
  --restart unless-stopped \
  -p 8080:8080 \
  -p 3000:3000 \
  -v $(pwd)/data:/app/data \
  -v $(pwd)/logs:/app/logs \
  -e NODE_ENV=production \
  -e WEB_PORT=8080 \
  -e PORT=3000 \
  node:18 \
  bash -c 'npm install && node src/index.js'
```

### 访问应用

启动成功后，访问：

- **Web管理界面**: http://localhost:8080/login.html
- **API文档**: http://localhost:8080/api/docs

**默认登录信息**:
```
用户名: admin
密码: Admin@123456
```

**⚠️ 重要**: 首次登录后请立即修改默认密码！

---

## 📚 使用文档

### 基本使用流程

1. **登录系统**
   - 访问 `/login.html`
   - 输入用户名密码
   - 登录成功后跳转主界面

2. **扫描目标**
   ```
   # 扫描单个IP
   目标: 192.168.1.1
   
   # 扫描域名 ⭐
   目标: www.example.com
   
   # 扫描网段
   目标: 192.168.1.0/24
   ```

3. **查看结果**
   - 实时监控扫描进度
   - 查看详细的扫描报告
   - 导出分析结果

4. **告警管理**
   - 查看实时告警
   - 分析攻击来源
   - 配置告警规则

### API 使用

```javascript
// 身份认证
POST /api/auth/login
{
  "username": "admin",
  "password": "Admin@123456"
}

// 开始扫描
POST /api/scan/start
{
  "target": "example.com",
  "options": {
    "ports": "1-1000",
    "deep": true
  }
}

// 查询结果
GET /api/scan/results/:scanId
```

详细API文档请参考 [API文档](./docs/API.md)

---

## 🏗️ 项目结构

```
ai-security-scanner/
├── src/
│   ├── auth/                 # 身份认证模块
│   │   ├── authManager.js    # 认证管理器
│   │   └── authMiddleware.js # 认证中间件
│   ├── scanner/              # 扫描模块
│   │   ├── advancedScanner.js # 高级扫描器
│   │   └── nmapScanner.js    # Nmap扫描器
│   ├── services/             # 服务模块
│   │   ├── monitor.js        # 监控服务
│   │   └── scheduler.js      # 任务调度
│   ├── web/                  # Web服务
│   │   ├── server.js         # Web服务器
│   │   └── public/           # 静态资源
│   └── index.js              # 主入口
├── data/                     # 数据目录
├── logs/                     # 日志目录
├── docker-compose.yml        # Docker编排
├── Dockerfile               # Docker镜像
├── package.json             # 项目配置
└── README.md                # 项目说明
```

---

## 🔧 配置说明

### 环境变量

创建 `.env` 文件进行配置：

```env
# 服务端口
WEB_PORT=8080
PORT=3000

# 环境
NODE_ENV=production

# 管理员账号（首次启动）
ADMIN_USERNAME=admin
ADMIN_PASSWORD=Admin@123456

# JWT密钥（生产环境必须修改）
JWT_SECRET=your-super-secret-jwt-key-change-in-production

# JWT过期时间
JWT_EXPIRES_IN=24h

# 数据库路径
DB_PATH=./data

# 日志级别
LOG_LEVEL=info
```

---

## 🐳 Docker 部署

### 云服务器部署

我们提供了便捷的部署脚本：

```bash
# 1. 上传项目到服务器
scp -r ai-security-scanner root@your-server-ip:/root/

# 2. SSH登录服务器
ssh root@your-server-ip

# 3. 运行部署脚本
cd /root/ai-security-scanner
chmod +x deploy-server.sh
./deploy-server.sh
```

详细部署指南请参考 [服务器部署指南](./服务器部署指南.md)

---

## 📖 文档目录

- [快速开始](./快速开始.md) - 详细使用教程
- [升级说明](./升级说明.md) - 版本升级内容
- [服务器部署指南](./服务器部署指南.md) - 云服务器部署
- [升级检查清单](./升级检查清单.md) - 功能验证清单
- [使用说明](./使用说明.md) - 常见问题解答

---

## 🔒 安全建议

### 生产环境部署

1. **修改默认密码**
   ```
   首次登录后立即在用户设置中修改
   ```

2. **更换JWT密钥**
   ```env
   JWT_SECRET=使用强随机字符串
   ```

3. **启用HTTPS**
   ```
   建议使用Nginx反向代理并配置SSL证书
   ```

4. **限制访问**
   ```
   配置防火墙规则，仅允许必要的IP访问
   ```

5. **定期备份**
   ```bash
   # 备份数据目录
   tar -czf backup-$(date +%Y%m%d).tar.gz data/ logs/
   ```

---

## 🐛 故障排除

### 常见问题

#### Q1: npm安装失败？

```bash
# 使用国内镜像加速
npm config set registry https://registry.npmmirror.com
npm install
```

#### Q2: 端口被占用？

```bash
# Windows
netstat -ano | findstr "8080"

# Linux/macOS
lsof -i :8080

# 修改 .env 文件中的端口配置
```

#### Q3: Docker容器无法启动？

```bash
# 查看日志
docker logs ai-security-scanner

# 检查端口占用
docker ps

# 重新构建
docker-compose down
docker-compose up -d --build
```

更多问题请查看 [使用说明.md](./使用说明.md) 的常见问题部分。

---

## 🛣️ 开发路线图

### v2.0 ✅ (当前版本)
- ✅ JWT身份认证系统
- ✅ 域名扫描支持
- ✅ 增强告警系统
- ✅ 企业级功能框架

### v2.1 🚧 (开发中)
- [ ] AI智能威胁分析
- [ ] 机器学习异常检测
- [ ] 多租户支持
- [ ] WebSocket实时通信优化

### v3.0 📅 (计划中)
- [ ] 分布式扫描引擎
- [ ] 插件系统
- [ ] 移动端App
- [ ] 云原生部署方案

---

## 🤝 贡献指南

我们欢迎所有形式的贡献！

### 如何贡献

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 开启 Pull Request

### 代码规范

- 使用 ESLint 进行代码检查
- 遵循 JavaScript Standard Style
- 提交前运行测试: `npm test`
- 编写清晰的提交信息

---

## 📄 许可证

本项目采用 MIT 许可证。详见 [LICENSE](LICENSE) 文件。

```
MIT License

Copyright (c) 2025 AI Security Scanner

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction...
```

---

## 🙏 致谢

感谢以下开源项目：

- [Node.js](https://nodejs.org/) - JavaScript运行时
- [Express](https://expressjs.com/) - Web框架
- [Socket.IO](https://socket.io/) - 实时通信
- [Nmap](https://nmap.org/) - 网络扫描工具
- [bcrypt](https://github.com/kelektiv/node.bcrypt.js) - 密码加密
- [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) - JWT实现

---

## 📞 联系方式

- **问题反馈**: [GitHub Issues](https://github.com/你的用户名/ai-security-scanner/issues)
- **功能建议**: [GitHub Discussions](https://github.com/你的用户名/ai-security-scanner/discussions)

---

<div align="center">

**如果这个项目对你有帮助，请给一个 ⭐ Star 支持一下！**

Made with ❤️ by AI Security Scanner Team

</div>

#!/usr/bin/env node

import express from 'express';
import { createServer } from 'http';
import { Server } from 'socket.io';
import cors from 'cors';
import dotenv from 'dotenv';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import logger from '../services/logger.js';
import monitorService from '../services/monitor.js';
import intrusionDetector from '../ids/intrusionDetector.js';
import portScanner from '../scanner/portScanner.js';
import alertService from '../services/alertService.js';
import schedulerService from '../services/scheduler.js';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const app = express();
const httpServer = createServer(app);
const io = new Server(httpServer, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST']
  }
});

const PORT = process.env.WEB_PORT || 8080;

// 中间件
app.use(cors());
app.use(express.json());
app.use(express.static(join(__dirname, 'public')));

// ============ API Routes ============

// 系统状态
app.get('/api/status', (req, res) => {
  const status = {
    uptime: process.uptime(),
    monitoring: monitorService.getStats(),
    timestamp: new Date()
  };
  res.json(status);
});

// 获取告警列表
app.get('/api/alerts', (req, res) => {
  const { severity, type, limit } = req.query;
  const alerts = intrusionDetector.getAlerts({
    severity,
    type,
    unhandled: req.query.unhandled === 'true'
  });
  
  const limitNum = parseInt(limit) || 50;
  res.json(alerts.slice(0, limitNum));
});

// 标记告警已处理
app.post('/api/alerts/:id/handle', (req, res) => {
  intrusionDetector.markHandled(req.params.id);
  res.json({ success: true });
});

// 获取统计信息
app.get('/api/stats', (req, res) => {
  const stats = {
    ids: intrusionDetector.getStats(),
    alerts: alertService.getStats(),
    monitor: monitorService.getStats()
  };
  res.json(stats);
});

// 执行扫描
app.post('/api/scan', async (req, res) => {
  try {
    const { target, type = 'quick', ports } = req.body;
    
    if (!target) {
      return res.status(400).json({ error: '缺少扫描目标' });
    }

    logger.info(`API扫描请求: ${target} (${type})`);
    
    let result;
    switch (type) {
      case 'full':
        result = await portScanner.fullScan(target);
        break;
      case 'range':
        const [start, end] = (ports || '1-1000').split('-').map(Number);
        result = await portScanner.scanRange(target, start, end);
        break;
      case 'nmap':
        result = await portScanner.nmapScan(target);
        break;
      default:
        result = await portScanner.quickScan(target);
    }

    // 评估风险
    const risks = portScanner.assessRisk(result.openPorts);
    
    res.json({
      success: true,
      result,
      risks
    });
  } catch (error) {
    logger.error(`扫描失败: ${error.message}`);
    res.status(500).json({ error: error.message });
  }
});

// 获取扫描历史
app.get('/api/scan/history', (req, res) => {
  // 实际应用中应该从数据库读取
  res.json([]);
});

// 获取威胁统计
app.get('/api/threats/stats', (req, res) => {
  const alerts = intrusionDetector.getAlerts();
  
  // 按类型统计
  const byType = alerts.reduce((acc, alert) => {
    acc[alert.type] = (acc[alert.type] || 0) + 1;
    return acc;
  }, {});

  // 按严重性统计
  const bySeverity = alerts.reduce((acc, alert) => {
    acc[alert.severity] = (acc[alert.severity] || 0) + 1;
    return acc;
  }, {});

  // 最近24小时
  const now = Date.now();
  const last24h = alerts.filter(a => 
    now - new Date(a.timestamp).getTime() < 24 * 60 * 60 * 1000
  );

  res.json({
    total: alerts.length,
    byType,
    bySeverity,
    last24h: last24h.length,
    recent: alerts.slice(-10).reverse()
  });
});

// 获取任务状态
app.get('/api/jobs', (req, res) => {
  const jobs = schedulerService.getJobStatus();
  res.json(jobs);
});

// 手动触发扫描任务
app.post('/api/jobs/scan', async (req, res) => {
  try {
    const { target } = req.body;
    const result = await schedulerService.triggerScan(target);
    res.json({ success: true, result });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// 健康检查
app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date() });
});

// ============ WebSocket ============

io.on('connection', (socket) => {
  logger.info(`客户端连接: ${socket.id}`);

  // 发送初始状态
  socket.emit('status', monitorService.getStats());

  // 监听威胁事件
  const threatHandler = (alert) => {
    socket.emit('threat', alert);
  };

  const metricsHandler = (metrics) => {
    socket.emit('metrics', metrics);
  };

  monitorService.on('threat_detected', threatHandler);
  monitorService.on('metrics', metricsHandler);

  socket.on('disconnect', () => {
    logger.info(`客户端断开: ${socket.id}`);
    monitorService.off('threat_detected', threatHandler);
    monitorService.off('metrics', metricsHandler);
  });

  // 客户端请求扫描
  socket.on('scan', async (data) => {
    try {
      const result = await portScanner.quickScan(data.target);
      socket.emit('scan_result', result);
    } catch (error) {
      socket.emit('scan_error', { error: error.message });
    }
  });
});

// ============ 启动服务器 ============

httpServer.listen(PORT, () => {
  logger.info(`🌐 Web服务器运行在 http://localhost:${PORT}`);
  console.log(`\n✅ Web管理界面: http://localhost:${PORT}`);
  console.log(`✅ API端点: http://localhost:${PORT}/api\n`);

  // 启动监控和调度服务
  monitorService.start();
  schedulerService.start();
});

// 优雅关闭
process.on('SIGINT', () => {
  logger.info('收到停止信号，关闭服务器...');
  monitorService.stop();
  schedulerService.stop();
  httpServer.close(() => {
    logger.info('服务器已关闭');
    process.exit(0);
  });
});

export default app;

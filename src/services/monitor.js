#!/usr/bin/env node

import EventEmitter from 'events';
import logger from './logger.js';
import intrusionDetector from '../ids/intrusionDetector.js';
import alertService from './alertService.js';
import os from 'os';

/**
 * 实时监控服务
 */
class MonitorService extends EventEmitter {
  constructor() {
    super();
    this.isRunning = false;
    this.metrics = {
      cpu: [],
      memory: [],
      network: [],
      threats: []
    };
    this.monitoringInterval = null;
  }

  /**
   * 启动监控
   */
  start() {
    if (this.isRunning) {
      logger.warn('监控服务已在运行');
      return;
    }

    this.isRunning = true;
    logger.info('🔍 实时监控服务启动');

    // 启动入侵检测
    intrusionDetector.start();

    // 监听威胁事件
    this.setupThreatListeners();

    // 启动系统监控
    this.startSystemMonitoring();

    // 模拟流量监控（实际环境中需要真实流量捕获）
    this.startTrafficSimulation();
  }

  /**
   * 停止监控
   */
  stop() {
    this.isRunning = false;
    intrusionDetector.stop();
    
    if (this.monitoringInterval) {
      clearInterval(this.monitoringInterval);
    }

    logger.info('监控服务已停止');
  }

  /**
   * 设置威胁监听器
   */
  setupThreatListeners() {
    intrusionDetector.on('threat', (alert) => {
      logger.warn(`检测到威胁: ${alert.type}`);
      this.metrics.threats.push({
        timestamp: Date.now(),
        ...alert
      });
      
      // 发送告警
      alertService.sendAlert(alert);
      
      // 广播给连接的客户端
      this.emit('threat_detected', alert);
    });

    intrusionDetector.on('critical_threat', (alert) => {
      logger.error(`🔴 严重威胁! ${alert.description}`);
      alertService.sendCriticalAlert(alert);
    });
  }

  /**
   * 启动系统监控
   */
  startSystemMonitoring() {
    this.monitoringInterval = setInterval(() => {
      const metrics = this.collectSystemMetrics();
      this.metrics.cpu.push(metrics.cpu);
      this.metrics.memory.push(metrics.memory);
      
      // 保持最近1000条记录
      if (this.metrics.cpu.length > 1000) {
        this.metrics.cpu.shift();
        this.metrics.memory.shift();
      }

      // 广播系统指标
      this.emit('metrics', metrics);
    }, 5000); // 每5秒
  }

  /**
   * 收集系统指标
   */
  collectSystemMetrics() {
    const cpus = os.cpus();
    const totalMem = os.totalmem();
    const freeMem = os.freemem();

    // 计算CPU使用率
    let totalIdle = 0;
    let totalTick = 0;
    cpus.forEach(cpu => {
      for (const type in cpu.times) {
        totalTick += cpu.times[type];
      }
      totalIdle += cpu.times.idle;
    });

    const idle = totalIdle / cpus.length;
    const total = totalTick / cpus.length;
    const cpuUsage = 100 - ~~(100 * idle / total);

    return {
      timestamp: Date.now(),
      cpu: {
        usage: cpuUsage,
        count: cpus.length
      },
      memory: {
        total: totalMem,
        free: freeMem,
        used: totalMem - freeMem,
        usagePercent: ((totalMem - freeMem) / totalMem * 100).toFixed(2)
      },
      uptime: os.uptime(),
      platform: os.platform()
    };
  }

  /**
   * 模拟流量监控（用于演示）
   */
  startTrafficSimulation() {
    setInterval(() => {
      // 模拟正常流量
      if (Math.random() > 0.3) {
        this.simulateNormalTraffic();
      }

      // 偶尔模拟可疑流量
      if (Math.random() > 0.9) {
        this.simulateSuspiciousTraffic();
      }
    }, 10000); // 每10秒
  }

  /**
   * 模拟正常流量
   */
  simulateNormalTraffic() {
    const trafficData = {
      sourceIp: this.randomIp(),
      destIp: '192.168.1.100',
      packets: this.generatePackets(5, 512),
      requestRate: Math.floor(Math.random() * 10),
      payload: 'GET / HTTP/1.1',
      timestamps: [Date.now()]
    };

    intrusionDetector.analyzeTraffic(trafficData);
  }

  /**
   * 模拟可疑流量
   */
  simulateSuspiciousTraffic() {
    const scenarios = [
      // 端口扫描
      {
        sourceIp: this.randomIp(),
        destIp: '192.168.1.100',
        packets: this.generatePackets(50, 64),
        ports: Array.from({ length: 20 }, (_, i) => 20 + i),
        requestRate: 15,
        payload: '',
        timestamps: Array.from({ length: 20 }, () => Date.now())
      },
      // SQL注入尝试
      {
        sourceIp: this.randomIp(),
        destIp: '192.168.1.100',
        packets: this.generatePackets(3, 256),
        requestRate: 2,
        payload: "' OR 1=1 UNION SELECT * FROM users --",
        timestamps: [Date.now()]
      },
      // DDoS
      {
        sourceIp: this.randomIp(),
        destIp: '192.168.1.100',
        packets: this.generatePackets(500, 128),
        requestRate: 150,
        payload: 'GET / HTTP/1.1',
        timestamps: Array.from({ length: 100 }, () => Date.now())
      }
    ];

    const scenario = scenarios[Math.floor(Math.random() * scenarios.length)];
    logger.debug('模拟可疑流量...');
    intrusionDetector.analyzeTraffic(scenario);
  }

  /**
   * 生成模拟数据包
   */
  generatePackets(count, avgSize) {
    return Array.from({ length: count }, () => ({
      size: avgSize + Math.floor(Math.random() * 100 - 50),
      protocol: ['TCP', 'UDP', 'ICMP'][Math.floor(Math.random() * 3)],
      port: Math.floor(Math.random() * 65535)
    }));
  }

  /**
   * 生成随机IP
   */
  randomIp() {
    return `${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
  }

  /**
   * 获取监控统计
   */
  getStats() {
    return {
      isRunning: this.isRunning,
      ids: intrusionDetector.getStats(),
      recentThreats: this.metrics.threats.slice(-10),
      systemMetrics: {
        cpu: this.metrics.cpu.slice(-10),
        memory: this.metrics.memory.slice(-10)
      }
    };
  }
}

const monitorService = new MonitorService();

// 如果直接运行此文件
if (import.meta.url === `file://${process.argv[1]}`) {
  monitorService.start();
  
  process.on('SIGINT', () => {
    logger.info('收到停止信号...');
    monitorService.stop();
    process.exit(0);
  });
}

export default monitorService;

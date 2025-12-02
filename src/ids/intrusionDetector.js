import EventEmitter from 'events';
import logger from '../services/logger.js';
import aiDetector from '../ai/detector.js';

/**
 * 入侵检测系统
 */
class IntrusionDetector extends EventEmitter {
  constructor() {
    super();
    this.isMonitoring = false;
    this.rules = this.loadRules();
    this.alerts = [];
    this.stats = {
      packetsAnalyzed: 0,
      threatsDetected: 0,
      alertsGenerated: 0
    };
  }

  /**
   * 加载检测规则
   */
  loadRules() {
    return {
      // 端口扫描检测
      portScan: {
        enabled: true,
        threshold: {
          ports: 10,
          timeWindow: 60000 // 1分钟
        }
      },
      // 暴力破解检测
      bruteForce: {
        enabled: true,
        threshold: {
          attempts: 5,
          timeWindow: 300000 // 5分钟
        }
      },
      // DDoS检测
      ddos: {
        enabled: true,
        threshold: {
          requestsPerSecond: 100,
          packetRate: 1000
        }
      },
      // SQL注入检测
      sqlInjection: {
        enabled: true,
        patterns: [
          /union.*select/i,
          /or\s+1\s*=\s*1/i,
          /drop\s+table/i,
          /exec\s*\(/i,
          /'.*or.*'/i
        ]
      },
      // XSS检测
      xss: {
        enabled: true,
        patterns: [
          /<script/i,
          /javascript:/i,
          /onerror\s*=/i,
          /onclick\s*=/i
        ]
      },
      // 异常流量检测
      anomalousTraffic: {
        enabled: true,
        baselineDeviation: 3.0
      }
    };
  }

  /**
   * 开始监控
   */
  start() {
    if (this.isMonitoring) {
      logger.warn('入侵检测已在运行');
      return;
    }

    this.isMonitoring = true;
    logger.info('入侵检测系统已启动');
    this.emit('started');
  }

  /**
   * 停止监控
   */
  stop() {
    this.isMonitoring = false;
    logger.info('入侵检测系统已停止');
    this.emit('stopped');
  }

  /**
   * 分析流量数据
   */
  async analyzeTraffic(trafficData) {
    if (!this.isMonitoring) return;

    this.stats.packetsAnalyzed++;

    // 使用AI检测器
    const aiThreats = aiDetector.analyzeTraffic(trafficData);
    
    // 规则引擎检测
    const ruleThreats = this.applyRules(trafficData);

    // 合并威胁
    const allThreats = [...aiThreats, ...ruleThreats];

    if (allThreats.length > 0) {
      this.stats.threatsDetected += allThreats.length;
      await this.handleThreats(allThreats, trafficData);
    }

    return allThreats;
  }

  /**
   * 应用检测规则
   */
  applyRules(data) {
    const threats = [];

    // 端口扫描检测
    if (this.rules.portScan.enabled) {
      const portScanThreat = this.detectPortScan(data);
      if (portScanThreat) threats.push(portScanThreat);
    }

    // 暴力破解检测
    if (this.rules.bruteForce.enabled) {
      const bruteForceThreat = this.detectBruteForce(data);
      if (bruteForceThreat) threats.push(bruteForceThreat);
    }

    // DDoS检测
    if (this.rules.ddos.enabled) {
      const ddosThreat = this.detectDDoS(data);
      if (ddosThreat) threats.push(ddosThreat);
    }

    // SQL注入检测
    if (this.rules.sqlInjection.enabled && data.payload) {
      const sqlThreat = this.detectSQLInjection(data.payload);
      if (sqlThreat) threats.push(sqlThreat);
    }

    // XSS检测
    if (this.rules.xss.enabled && data.payload) {
      const xssThreat = this.detectXSS(data.payload);
      if (xssThreat) threats.push(xssThreat);
    }

    return threats;
  }

  /**
   * 检测端口扫描
   */
  detectPortScan(data) {
    if (!data.ports || data.ports.length < this.rules.portScan.threshold.ports) {
      return null;
    }

    return {
      type: 'port_scan',
      severity: 'high',
      description: `检测到端口扫描: ${data.ports.length} 个端口`,
      source: data.sourceIp,
      timestamp: new Date(),
      details: {
        ports: data.ports,
        rate: data.requestRate
      }
    };
  }

  /**
   * 检测暴力破解
   */
  detectBruteForce(data) {
    if (!data.failedAttempts || data.failedAttempts < this.rules.bruteForce.threshold.attempts) {
      return null;
    }

    return {
      type: 'brute_force',
      severity: 'high',
      description: `检测到暴力破解尝试: ${data.failedAttempts} 次失败`,
      source: data.sourceIp,
      timestamp: new Date(),
      details: {
        attempts: data.failedAttempts,
        target: data.target
      }
    };
  }

  /**
   * 检测DDoS
   */
  detectDDoS(data) {
    if (!data.requestRate || data.requestRate < this.rules.ddos.threshold.requestsPerSecond) {
      return null;
    }

    return {
      type: 'ddos',
      severity: 'critical',
      description: `检测到DDoS攻击: ${data.requestRate} 请求/秒`,
      source: data.sourceIp,
      timestamp: new Date(),
      details: {
        requestRate: data.requestRate,
        packetCount: data.packetCount
      }
    };
  }

  /**
   * 检测SQL注入
   */
  detectSQLInjection(payload) {
    for (const pattern of this.rules.sqlInjection.patterns) {
      if (pattern.test(payload)) {
        return {
          type: 'sql_injection',
          severity: 'critical',
          description: '检测到SQL注入尝试',
          timestamp: new Date(),
          details: {
            pattern: pattern.toString(),
            payload: payload.substring(0, 100)
          }
        };
      }
    }
    return null;
  }

  /**
   * 检测XSS
   */
  detectXSS(payload) {
    for (const pattern of this.rules.xss.patterns) {
      if (pattern.test(payload)) {
        return {
          type: 'xss',
          severity: 'high',
          description: '检测到XSS攻击尝试',
          timestamp: new Date(),
          details: {
            pattern: pattern.toString(),
            payload: payload.substring(0, 100)
          }
        };
      }
    }
    return null;
  }

  /**
   * 处理威胁
   */
  async handleThreats(threats, originalData) {
    for (const threat of threats) {
      const alert = {
        id: this.generateAlertId(),
        ...threat,
        originalData: originalData,
        handled: false
      };

      this.alerts.push(alert);
      this.stats.alertsGenerated++;

      logger.warn(`🚨 威胁告警: ${threat.type} - ${threat.description}`);
      
      // 触发告警事件
      this.emit('threat', alert);

      // 自动响应
      await this.autoRespond(alert);
    }
  }

  /**
   * 自动响应
   */
  async autoRespond(alert) {
    // 根据威胁类型和严重性采取行动
    switch (alert.severity) {
      case 'critical':
        logger.error(`🔴 严重威胁! 类型: ${alert.type}`);
        // 可以在这里实现自动阻断等措施
        this.emit('critical_threat', alert);
        break;
      case 'high':
        logger.warn(`🟠 高危威胁! 类型: ${alert.type}`);
        this.emit('high_threat', alert);
        break;
      default:
        logger.info(`🟡 检测到威胁: ${alert.type}`);
        this.emit('normal_threat', alert);
    }
  }

  /**
   * 获取统计信息
   */
  getStats() {
    return {
      ...this.stats,
      isMonitoring: this.isMonitoring,
      activeAlerts: this.alerts.filter(a => !a.handled).length,
      totalAlerts: this.alerts.length
    };
  }

  /**
   * 获取告警列表
   */
  getAlerts(filter = {}) {
    let filtered = [...this.alerts];

    if (filter.severity) {
      filtered = filtered.filter(a => a.severity === filter.severity);
    }

    if (filter.type) {
      filtered = filtered.filter(a => a.type === filter.type);
    }

    if (filter.unhandled) {
      filtered = filtered.filter(a => !a.handled);
    }

    return filtered.sort((a, b) => b.timestamp - a.timestamp);
  }

  /**
   * 标记告警为已处理
   */
  markHandled(alertId) {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.handled = true;
      logger.info(`告警 ${alertId} 已标记为已处理`);
    }
  }

  /**
   * 生成告警ID
   */
  generateAlertId() {
    return `alert_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }

  /**
   * 清除旧告警
   */
  clearOldAlerts(maxAge = 7 * 24 * 60 * 60 * 1000) {
    const cutoff = Date.now() - maxAge;
    const before = this.alerts.length;
    this.alerts = this.alerts.filter(a => a.timestamp.getTime() > cutoff);
    const removed = before - this.alerts.length;
    if (removed > 0) {
      logger.info(`清除了 ${removed} 条过期告警`);
    }
  }
}

export default new IntrusionDetector();

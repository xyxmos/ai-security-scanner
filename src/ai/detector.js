import logger from '../services/logger.js';

/**
 * AI威胁检测引擎
 * 使用机器学习算法检测异常行为和潜在威胁
 */
class AIDetector {
  constructor() {
    this.threshold = parseFloat(process.env.AI_THRESHOLD || 0.75);
    this.patterns = this.loadPatterns();
    this.history = [];
    this.maxHistory = 1000;
  }

  /**
   * 加载威胁模式库
   */
  loadPatterns() {
    return {
      // 端口扫描特征
      portScan: {
        weight: 0.8,
        indicators: ['rapid_port_access', 'sequential_ports', 'common_scan_ports']
      },
      // SQL注入特征
      sqlInjection: {
        weight: 0.9,
        indicators: ['union_select', 'or_1=1', 'drop_table', 'exec_cmd']
      },
      // XSS攻击特征
      xss: {
        weight: 0.85,
        indicators: ['script_tag', 'javascript:', 'onerror=', 'onclick=']
      },
      // DDoS特征
      ddos: {
        weight: 0.95,
        indicators: ['high_request_rate', 'syn_flood', 'udp_flood']
      },
      // 暴力破解特征
      bruteForce: {
        weight: 0.9,
        indicators: ['multiple_failed_login', 'dictionary_attack', 'credential_stuffing']
      },
      // 异常流量特征
      anomalousTraffic: {
        weight: 0.7,
        indicators: ['unusual_protocol', 'unexpected_port', 'large_payload']
      }
    };
  }

  /**
   * 分析网络流量数据
   */
  analyzeTraffic(trafficData) {
    const threats = [];
    const features = this.extractFeatures(trafficData);
    
    // 检测各种威胁模式
    for (const [threatType, pattern] of Object.entries(this.patterns)) {
      const score = this.calculateThreatScore(features, pattern);
      
      if (score >= this.threshold) {
        threats.push({
          type: threatType,
          score: score,
          confidence: this.calculateConfidence(score),
          timestamp: new Date(),
          data: trafficData,
          indicators: this.getMatchedIndicators(features, pattern)
        });
        
        logger.warn(`AI检测到威胁: ${threatType}, 得分: ${score.toFixed(2)}`);
      }
    }
    
    // 学习正常行为
    if (threats.length === 0) {
      this.learnNormalBehavior(features);
    }
    
    return threats;
  }

  /**
   * 提取流量特征
   */
  extractFeatures(data) {
    const features = {
      packetCount: data.packets?.length || 0,
      avgPacketSize: this.calculateAvgPacketSize(data.packets),
      protocols: this.extractProtocols(data.packets),
      ports: this.extractPorts(data.packets),
      requestRate: data.requestRate || 0,
      payloadAnalysis: this.analyzePayload(data.payload),
      timeDistribution: this.analyzeTimeDistribution(data.timestamps),
      ipReputation: this.checkIpReputation(data.sourceIp)
    };
    
    return features;
  }

  /**
   * 计算威胁得分
   */
  calculateThreatScore(features, pattern) {
    let score = 0;
    let matchCount = 0;
    
    // 端口扫描检测
    if (pattern.indicators.includes('rapid_port_access')) {
      if (features.ports.length > 10 && features.requestRate > 5) {
        score += 0.3;
        matchCount++;
      }
    }
    
    if (pattern.indicators.includes('sequential_ports')) {
      if (this.isSequentialPorts(features.ports)) {
        score += 0.25;
        matchCount++;
      }
    }
    
    // SQL注入检测
    if (pattern.indicators.includes('union_select')) {
      if (features.payloadAnalysis.sqlKeywords > 2) {
        score += 0.4;
        matchCount++;
      }
    }
    
    // XSS检测
    if (pattern.indicators.includes('script_tag')) {
      if (features.payloadAnalysis.scriptTags > 0) {
        score += 0.35;
        matchCount++;
      }
    }
    
    // DDoS检测
    if (pattern.indicators.includes('high_request_rate')) {
      if (features.requestRate > 100) {
        score += 0.5;
        matchCount++;
      }
    }
    
    // 暴力破解检测
    if (pattern.indicators.includes('multiple_failed_login')) {
      if (features.failedAttempts > 5) {
        score += 0.45;
        matchCount++;
      }
    }
    
    // 应用模式权重
    score *= pattern.weight;
    
    // 异常检测 - 与历史行为对比
    const anomalyScore = this.detectAnomaly(features);
    score += anomalyScore * 0.3;
    
    return Math.min(score, 1.0);
  }

  /**
   * 检测异常行为
   */
  detectAnomaly(features) {
    if (this.history.length < 10) return 0;
    
    const historicalAvg = this.calculateHistoricalAverage();
    let anomalyScore = 0;
    
    // 检测请求率异常
    if (features.requestRate > historicalAvg.requestRate * 3) {
      anomalyScore += 0.3;
    }
    
    // 检测数据包大小异常
    if (features.avgPacketSize > historicalAvg.avgPacketSize * 2) {
      anomalyScore += 0.2;
    }
    
    // 检测端口访问异常
    if (features.ports.length > historicalAvg.portCount * 2) {
      anomalyScore += 0.25;
    }
    
    return Math.min(anomalyScore, 1.0);
  }

  /**
   * 学习正常行为
   */
  learnNormalBehavior(features) {
    this.history.push({
      timestamp: Date.now(),
      features: features
    });
    
    if (this.history.length > this.maxHistory) {
      this.history.shift();
    }
  }

  /**
   * 计算历史平均值
   */
  calculateHistoricalAverage() {
    if (this.history.length === 0) {
      return { requestRate: 0, avgPacketSize: 0, portCount: 0 };
    }
    
    const sum = this.history.reduce((acc, item) => ({
      requestRate: acc.requestRate + item.features.requestRate,
      avgPacketSize: acc.avgPacketSize + item.features.avgPacketSize,
      portCount: acc.portCount + item.features.ports.length
    }), { requestRate: 0, avgPacketSize: 0, portCount: 0 });
    
    return {
      requestRate: sum.requestRate / this.history.length,
      avgPacketSize: sum.avgPacketSize / this.history.length,
      portCount: sum.portCount / this.history.length
    };
  }

  /**
   * 辅助方法
   */
  calculateAvgPacketSize(packets = []) {
    if (packets.length === 0) return 0;
    return packets.reduce((sum, p) => sum + (p.size || 0), 0) / packets.length;
  }

  extractProtocols(packets = []) {
    return [...new Set(packets.map(p => p.protocol).filter(Boolean))];
  }

  extractPorts(packets = []) {
    return [...new Set(packets.map(p => p.port).filter(Boolean))];
  }

  isSequentialPorts(ports) {
    if (ports.length < 3) return false;
    const sorted = [...ports].sort((a, b) => a - b);
    let sequential = 0;
    for (let i = 1; i < sorted.length; i++) {
      if (sorted[i] - sorted[i-1] === 1) sequential++;
    }
    return sequential >= ports.length * 0.7;
  }

  analyzePayload(payload = '') {
    const sqlKeywords = (payload.match(/union|select|insert|update|delete|drop|exec/gi) || []).length;
    const scriptTags = (payload.match(/<script|javascript:|onerror=|onclick=/gi) || []).length;
    
    return { sqlKeywords, scriptTags };
  }

  analyzeTimeDistribution(timestamps = []) {
    // 分析时间分布模式
    return { variance: 0, pattern: 'normal' };
  }

  checkIpReputation(ip) {
    // 简化的IP信誉检查
    return { score: 0.5, blacklisted: false };
  }

  calculateConfidence(score) {
    return (score * 100).toFixed(2) + '%';
  }

  getMatchedIndicators(features, pattern) {
    return pattern.indicators.filter(indicator => {
      // 返回匹配的指标
      return true; // 简化实现
    });
  }
}

export default new AIDetector();

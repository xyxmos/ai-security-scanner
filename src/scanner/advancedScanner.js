#!/usr/bin/env node

import { promisify } from 'util';
import dns from 'dns';
import net from 'net';
import portScanner from './portScanner.js';
import logger from '../services/logger.js';

const dnsResolve = promisify(dns.resolve4);
const dnsResolve6 = promisify(dns.resolve6);
const dnsReverseLookup = promisify(dns.reverse);

class AdvancedScanner {
  constructor() {
    this.scanHistory = [];
    this.vulnerabilityDb = this.initVulnerabilityDb();
  }

  /**
   * 初始化漏洞数据库
   */
  initVulnerabilityDb() {
    return {
      // 常见端口的已知漏洞
      21: ['FTP匿名登录', 'FTP弱密码', 'ProFTPD漏洞'],
      22: ['SSH弱密码', 'SSH暴力破解', '过时SSH协议'],
      23: ['Telnet明文传输', 'Telnet弱密码'],
      25: ['SMTP开放中继', 'SMTP垃圾邮件'],
      80: ['HTTP未加密', 'Web应用漏洞', 'SQL注入', 'XSS'],
      443: ['SSL/TLS配置问题', 'HTTPS证书过期', 'Heartbleed'],
      3306: ['MySQL弱密码', 'MySQL远程访问', 'SQL注入'],
      3389: ['RDP暴力破解', 'BlueKeep漏洞'],
      5432: ['PostgreSQL弱密码', '未授权访问'],
      6379: ['Redis未授权访问', 'Redis弱密码'],
      27017: ['MongoDB未授权访问'],
      8080: ['Web管理界面暴露', '默认凭据'],
      9200: ['Elasticsearch未授权访问']
    };
  }

  /**
   * 智能目标解析（支持IP、域名、CIDR）
   */
  async parseTarget(target) {
    logger.info(`解析扫描目标: ${target}`);
    
    const results = [];

    // CIDR范围 (例: 192.168.1.0/24)
    if (target.includes('/')) {
      results.push(...this.parseCIDR(target));
    }
    // IP范围 (例: 192.168.1.1-10)
    else if (target.includes('-')) {
      results.push(...this.parseIPRange(target));
    }
    // 域名
    else if (this.isDomain(target)) {
      try {
        const ips = await this.resolveDomain(target);
        results.push(...ips.map(ip => ({ 
          ip, 
          domain: target,
          type: 'domain'
        })));
      } catch (error) {
        logger.error(`域名解析失败: ${target} - ${error.message}`);
        throw new Error(`域名解析失败: ${error.message}`);
      }
    }
    // 单个IP
    else if (net.isIPv4(target) || net.isIPv6(target)) {
      results.push({ ip: target, type: 'ip' });
    }
    else {
      throw new Error(`无效的目标格式: ${target}`);
    }

    return results;
  }

  /**
   * 域名解析
   */
  async resolveDomain(domain) {
    const results = [];
    
    try {
      // 解析IPv4
      const ipv4 = await dnsResolve(domain);
      results.push(...ipv4);
      logger.info(`域名 ${domain} 解析到 IPv4: ${ipv4.join(', ')}`);
    } catch (error) {
      logger.warn(`IPv4解析失败: ${domain}`);
    }

    try {
      // 解析IPv6
      const ipv6 = await dnsResolve6(domain);
      results.push(...ipv6);
      logger.info(`域名 ${domain} 解析到 IPv6: ${ipv6.join(', ')}`);
    } catch (error) {
      // IPv6可能不存在，这是正常的
    }

    if (results.length === 0) {
      throw new Error('无法解析域名');
    }

    return results;
  }

  /**
   * 反向DNS查询
   */
  async reverseLookup(ip) {
    try {
      const hostnames = await dnsReverseLookup(ip);
      return hostnames[0] || null;
    } catch (error) {
      return null;
    }
  }

  /**
   * 判断是否为域名
   */
  isDomain(str) {
    const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;
    return domainRegex.test(str);
  }

  /**
   * 解析CIDR
   */
  parseCIDR(cidr) {
    const [baseIP, bits] = cidr.split('/');
    const maskBits = parseInt(bits);
    
    if (maskBits < 24 || maskBits > 32) {
      throw new Error('CIDR范围必须在 /24 到 /32 之间');
    }

    const hosts = Math.pow(2, 32 - maskBits);
    if (hosts > 256) {
      throw new Error('IP范围过大，最多支持256个IP');
    }

    const baseParts = baseIP.split('.').map(Number);
    const results = [];

    for (let i = 0; i < hosts; i++) {
      const ip = [...baseParts];
      ip[3] = (ip[3] + i) % 256;
      if (ip[3] === 0 || ip[3] === 255) continue; // 跳过网络地址和广播地址
      
      results.push({ ip: ip.join('.'), type: 'ip' });
    }

    return results;
  }

  /**
   * 解析IP范围
   */
  parseIPRange(range) {
    const match = range.match(/^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$/);
    if (!match) {
      throw new Error('IP范围格式错误，正确格式: 192.168.1.1-10');
    }

    const [, prefix, start, end] = match;
    const startNum = parseInt(start);
    const endNum = parseInt(end);

    if (startNum > endNum || endNum > 254) {
      throw new Error('IP范围无效');
    }

    if (endNum - startNum > 255) {
      throw new Error('IP范围过大，最多支持256个IP');
    }

    const results = [];
    for (let i = startNum; i <= endNum; i++) {
      results.push({ ip: `${prefix}${i}`, type: 'ip' });
    }

    return results;
  }

  /**
   * 综合扫描（支持所有目标类型）
   */
  async comprehensiveScan(target, options = {}) {
    const startTime = Date.now();
    
    try {
      // 解析目标
      const targets = await this.parseTarget(target);
      logger.info(`扫描目标数量: ${targets.length}`);

      const results = [];
      
      for (const targetInfo of targets) {
        const { ip, domain } = targetInfo;
        
        logger.info(`正在扫描: ${domain || ip}`);
        
        // 端口扫描
        const portScanResult = await portScanner.quickScan(ip);
        
        // 反向DNS查询
        const hostname = domain || await this.reverseLookup(ip);
        
        // 漏洞检测
        const vulnerabilities = this.detectVulnerabilities(portScanResult.openPorts);
        
        // 风险评估
        const riskScore = this.calculateRiskScore(portScanResult.openPorts, vulnerabilities);
        
        // 服务指纹识别
        const services = await this.identifyServices(ip, portScanResult.openPorts);
        
        results.push({
          ip,
          hostname,
          domain,
          ports: portScanResult.openPorts,
          services,
          vulnerabilities,
          riskScore,
          riskLevel: this.getRiskLevel(riskScore),
          scanTime: new Date().toISOString(),
          responseTime: portScanResult.timing?.duration || 0
        });
      }

      const scanResult = {
        target,
        targetCount: targets.length,
        results,
        summary: this.generateSummary(results),
        duration: Date.now() - startTime,
        timestamp: new Date().toISOString()
      };

      // 保存扫描历史
      this.scanHistory.push(scanResult);
      
      return scanResult;
    } catch (error) {
      logger.error(`扫描失败: ${error.message}`);
      throw error;
    }
  }

  /**
   * 漏洞检测
   */
  detectVulnerabilities(openPorts) {
    const vulnerabilities = [];

    openPorts.forEach(portInfo => {
      const port = portInfo.port;
      const knownVulns = this.vulnerabilityDb[port] || [];
      
      knownVulns.forEach(vuln => {
        vulnerabilities.push({
          port,
          type: vuln,
          severity: this.getVulnerabilitySeverity(vuln),
          description: this.getVulnerabilityDescription(vuln),
          recommendation: this.getRecommendation(vuln)
        });
      });

      // 检测常见风险端口
      if (this.isDangerousPort(port)) {
        vulnerabilities.push({
          port,
          type: '高风险端口开放',
          severity: 'high',
          description: `端口 ${port} 不应对外开放`,
          recommendation: '关闭该端口或限制访问来源'
        });
      }
    });

    return vulnerabilities;
  }

  /**
   * 服务识别
   */
  async identifyServices(ip, openPorts) {
    const services = [];
    const serviceMap = {
      20: 'FTP-Data',
      21: 'FTP',
      22: 'SSH',
      23: 'Telnet',
      25: 'SMTP',
      53: 'DNS',
      80: 'HTTP',
      110: 'POP3',
      143: 'IMAP',
      443: 'HTTPS',
      445: 'SMB',
      1433: 'MSSQL',
      3306: 'MySQL',
      3389: 'RDP',
      5432: 'PostgreSQL',
      5900: 'VNC',
      6379: 'Redis',
      8080: 'HTTP-Proxy',
      8443: 'HTTPS-Alt',
      9200: 'Elasticsearch',
      27017: 'MongoDB'
    };

    for (const portInfo of openPorts) {
      const port = portInfo.port;
      services.push({
        port,
        service: serviceMap[port] || 'Unknown',
        version: await this.detectServiceVersion(ip, port),
        banner: portInfo.banner || null
      });
    }

    return services;
  }

  /**
   * 服务版本检测（简化版）
   */
  async detectServiceVersion(ip, port) {
    // 实际应用中应该进行更深入的指纹识别
    return 'Unknown';
  }

  /**
   * 风险评分计算
   */
  calculateRiskScore(openPorts, vulnerabilities) {
    let score = 0;

    // 开放端口数量
    score += openPorts.length * 5;

    // 漏洞严重性
    vulnerabilities.forEach(vuln => {
      switch (vuln.severity) {
        case 'critical':
          score += 30;
          break;
        case 'high':
          score += 20;
          break;
        case 'medium':
          score += 10;
          break;
        case 'low':
          score += 5;
          break;
      }
    });

    // 危险端口
    openPorts.forEach(portInfo => {
      if (this.isDangerousPort(portInfo.port)) {
        score += 15;
      }
    });

    return Math.min(score, 100);
  }

  /**
   * 风险等级
   */
  getRiskLevel(score) {
    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 40) return 'medium';
    if (score >= 20) return 'low';
    return 'safe';
  }

  /**
   * 危险端口判断
   */
  isDangerousPort(port) {
    const dangerousPorts = [23, 3389, 5900, 6379, 27017, 9200];
    return dangerousPorts.includes(port);
  }

  /**
   * 获取漏洞严重性
   */
  getVulnerabilitySeverity(vulnType) {
    const criticalKeywords = ['未授权', 'RCE', '远程代码执行'];
    const highKeywords = ['弱密码', '暴力破解', '信息泄露'];
    const mediumKeywords = ['配置问题', '过时协议'];
    
    if (criticalKeywords.some(k => vulnType.includes(k))) return 'critical';
    if (highKeywords.some(k => vulnType.includes(k))) return 'high';
    if (mediumKeywords.some(k => vulnType.includes(k))) return 'medium';
    return 'low';
  }

  /**
   * 获取漏洞描述
   */
  getVulnerabilityDescription(vulnType) {
    const descriptions = {
      'FTP匿名登录': 'FTP服务允许匿名登录，可能导致敏感数据泄露',
      'SSH弱密码': 'SSH服务使用弱密码，容易被暴力破解',
      'MySQL未授权访问': 'MySQL数据库允许未授权访问，可能导致数据泄露',
      'Redis未授权访问': 'Redis服务未设置密码，存在严重安全风险',
      'RDP暴力破解': 'RDP服务暴露在公网，容易遭受暴力破解攻击'
    };
    return descriptions[vulnType] || vulnType;
  }

  /**
   * 获取修复建议
   */
  getRecommendation(vulnType) {
    const recommendations = {
      'FTP匿名登录': '禁用FTP匿名登录，使用SFTP替代',
      'SSH弱密码': '设置强密码策略，启用密钥认证',
      'MySQL未授权访问': '配置MySQL访问控制，限制远程访问',
      'Redis未授权访问': '设置Redis密码，绑定到127.0.0.1',
      'RDP暴力破解': '限制RDP访问IP，启用网络级别身份验证'
    };
    return recommendations[vulnType] || '请参考安全最佳实践进行加固';
  }

  /**
   * 生成扫描摘要
   */
  generateSummary(results) {
    const totalHosts = results.length;
    const totalOpenPorts = results.reduce((sum, r) => sum + r.ports.length, 0);
    const totalVulnerabilities = results.reduce((sum, r) => sum + r.vulnerabilities.length, 0);
    
    const riskDistribution = results.reduce((acc, r) => {
      acc[r.riskLevel] = (acc[r.riskLevel] || 0) + 1;
      return acc;
    }, {});

    return {
      totalHosts,
      totalOpenPorts,
      totalVulnerabilities,
      riskDistribution,
      highRiskHosts: results.filter(r => r.riskLevel === 'high' || r.riskLevel === 'critical').length
    };
  }

  /**
   * 获取扫描历史
   */
  getScanHistory(limit = 10) {
    return this.scanHistory.slice(-limit).reverse();
  }

  /**
   * 导出扫描报告
   */
  exportReport(scanResult, format = 'json') {
    switch (format) {
      case 'json':
        return JSON.stringify(scanResult, null, 2);
      
      case 'csv':
        return this.convertToCSV(scanResult);
      
      case 'html':
        return this.convertToHTML(scanResult);
      
      default:
        throw new Error(`不支持的格式: ${format}`);
    }
  }

  /**
   * 转换为CSV
   */
  convertToCSV(scanResult) {
    const lines = ['IP,域名,开放端口,风险等级,漏洞数,扫描时间'];
    
    scanResult.results.forEach(result => {
      const ports = result.ports.map(p => p.port).join(';');
      const line = [
        result.ip,
        result.hostname || result.domain || '',
        ports,
        result.riskLevel,
        result.vulnerabilities.length,
        result.scanTime
      ].join(',');
      
      lines.push(line);
    });

    return lines.join('\n');
  }

  /**
   * 转换为HTML报告
   */
  convertToHTML(scanResult) {
    return `
<!DOCTYPE html>
<html>
<head>
  <title>安全扫描报告 - ${scanResult.target}</title>
  <meta charset="UTF-8">
  <style>
    body { font-family: Arial, sans-serif; margin: 20px; }
    h1 { color: #333; }
    table { border-collapse: collapse; width: 100%; margin: 20px 0; }
    th, td { border: 1px solid #ddd; padding: 12px; text-align: left; }
    th { background-color: #4CAF50; color: white; }
    .critical { background-color: #f44336; color: white; }
    .high { background-color: #ff9800; }
    .medium { background-color: #ffeb3b; }
    .low { background-color: #8bc34a; }
    .safe { background-color: #4caf50; color: white; }
  </style>
</head>
<body>
  <h1>🛡️ 安全扫描报告</h1>
  <p><strong>扫描目标:</strong> ${scanResult.target}</p>
  <p><strong>扫描时间:</strong> ${scanResult.timestamp}</p>
  <p><strong>扫描耗时:</strong> ${scanResult.duration}ms</p>
  
  <h2>扫描摘要</h2>
  <ul>
    <li>主机总数: ${scanResult.summary.totalHosts}</li>
    <li>开放端口: ${scanResult.summary.totalOpenPorts}</li>
    <li>发现漏洞: ${scanResult.summary.totalVulnerabilities}</li>
    <li>高危主机: ${scanResult.summary.highRiskHosts}</li>
  </ul>

  <h2>详细结果</h2>
  <table>
    <tr>
      <th>IP地址</th>
      <th>主机名</th>
      <th>开放端口</th>
      <th>风险等级</th>
      <th>漏洞数</th>
    </tr>
    ${scanResult.results.map(r => `
    <tr class="${r.riskLevel}">
      <td>${r.ip}</td>
      <td>${r.hostname || r.domain || '-'}</td>
      <td>${r.ports.map(p => p.port).join(', ')}</td>
      <td>${r.riskLevel.toUpperCase()}</td>
      <td>${r.vulnerabilities.length}</td>
    </tr>
    `).join('')}
  </table>

  <p><em>报告生成于: ${new Date().toLocaleString('zh-CN')}</em></p>
</body>
</html>
    `;
  }
}

export default new AdvancedScanner();

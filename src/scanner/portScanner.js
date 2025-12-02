import { exec } from 'child_process';
import { promisify } from 'util';
import logger from '../services/logger.js';
import net from 'net';

const execAsync = promisify(exec);

/**
 * 端口扫描器
 */
class PortScanner {
  constructor() {
    this.commonPorts = [
      21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
      1723, 3306, 3389, 5900, 8080, 8443, 8888, 27017, 6379, 5432
    ];
  }

  /**
   * 扫描单个端口
   */
  async scanPort(host, port, timeout = 2000) {
    return new Promise((resolve) => {
      const socket = new net.Socket();
      const timer = setTimeout(() => {
        socket.destroy();
        resolve({ port, open: false, service: null });
      }, timeout);

      socket.on('connect', () => {
        clearTimeout(timer);
        socket.destroy();
        resolve({
          port,
          open: true,
          service: this.getServiceName(port)
        });
      });

      socket.on('error', () => {
        clearTimeout(timer);
        resolve({ port, open: false, service: null });
      });

      socket.connect(port, host);
    });
  }

  /**
   * 扫描多个端口
   */
  async scanPorts(host, ports = null, options = {}) {
    const portsToScan = ports || this.commonPorts;
    logger.info(`开始扫描 ${host} 的 ${portsToScan.length} 个端口...`);

    const results = [];
    const batchSize = options.concurrent || 10;

    for (let i = 0; i < portsToScan.length; i += batchSize) {
      const batch = portsToScan.slice(i, i + batchSize);
      const batchResults = await Promise.all(
        batch.map(port => this.scanPort(host, port, options.timeout))
      );
      results.push(...batchResults);
    }

    const openPorts = results.filter(r => r.open);
    logger.info(`扫描完成: ${openPorts.length} 个开放端口`);

    return {
      host,
      timestamp: new Date(),
      totalScanned: portsToScan.length,
      openPorts: openPorts,
      closedPorts: results.filter(r => !r.open).length
    };
  }

  /**
   * 扫描端口范围
   */
  async scanRange(host, startPort, endPort, options = {}) {
    const ports = [];
    for (let port = startPort; port <= endPort; port++) {
      ports.push(port);
    }
    return this.scanPorts(host, ports, options);
  }

  /**
   * 快速扫描（仅常用端口）
   */
  async quickScan(host, options = {}) {
    return this.scanPorts(host, this.commonPorts, options);
  }

  /**
   * 全端口扫描
   */
  async fullScan(host, options = {}) {
    logger.warn(`全端口扫描需要较长时间...`);
    return this.scanRange(host, 1, 65535, options);
  }

  /**
   * 使用nmap扫描（如果可用）
   */
  async nmapScan(target, options = {}) {
    try {
      const flags = options.aggressive ? '-A' : '-sV';
      const command = `nmap ${flags} ${target}`;
      
      logger.info(`执行nmap扫描: ${command}`);
      const { stdout } = await execAsync(command);
      
      return this.parseNmapOutput(stdout);
    } catch (error) {
      logger.error(`Nmap扫描失败: ${error.message}`);
      logger.info('回退到内置端口扫描器...');
      return this.quickScan(target, options);
    }
  }

  /**
   * 解析nmap输出
   */
  parseNmapOutput(output) {
    const lines = output.split('\n');
    const openPorts = [];
    
    for (const line of lines) {
      const match = line.match(/(\d+)\/tcp\s+open\s+(\S+)/);
      if (match) {
        openPorts.push({
          port: parseInt(match[1]),
          open: true,
          service: match[2]
        });
      }
    }

    return {
      timestamp: new Date(),
      openPorts,
      totalScanned: openPorts.length,
      rawOutput: output
    };
  }

  /**
   * 获取服务名称
   */
  getServiceName(port) {
    const services = {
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
      3306: 'MySQL',
      3389: 'RDP',
      5432: 'PostgreSQL',
      5900: 'VNC',
      6379: 'Redis',
      8080: 'HTTP-Proxy',
      8443: 'HTTPS-Alt',
      27017: 'MongoDB'
    };
    return services[port] || 'Unknown';
  }

  /**
   * 检测服务版本
   */
  async detectServiceVersion(host, port) {
    try {
      const socket = new net.Socket();
      
      return new Promise((resolve) => {
        const timeout = setTimeout(() => {
          socket.destroy();
          resolve({ version: 'Unknown', banner: '' });
        }, 3000);

        let banner = '';

        socket.on('data', (data) => {
          banner += data.toString();
        });

        socket.on('connect', () => {
          // 发送探测数据
          socket.write('HEAD / HTTP/1.0\r\n\r\n');
        });

        socket.on('end', () => {
          clearTimeout(timeout);
          resolve({
            version: this.parseVersion(banner),
            banner: banner.substring(0, 200)
          });
        });

        socket.on('error', () => {
          clearTimeout(timeout);
          resolve({ version: 'Unknown', banner: '' });
        });

        socket.connect(port, host);
      });
    } catch (error) {
      return { version: 'Unknown', banner: '' };
    }
  }

  /**
   * 解析版本信息
   */
  parseVersion(banner) {
    const matches = banner.match(/Server:\s*([^\r\n]+)/i);
    return matches ? matches[1] : 'Unknown';
  }

  /**
   * 评估端口风险
   */
  assessRisk(openPorts) {
    const risks = {
      high: [],
      medium: [],
      low: []
    };

    const highRiskPorts = [21, 23, 445, 3389, 5900]; // FTP, Telnet, SMB, RDP, VNC
    const mediumRiskPorts = [22, 3306, 5432, 6379, 27017]; // SSH, Databases

    for (const portInfo of openPorts) {
      if (highRiskPorts.includes(portInfo.port)) {
        risks.high.push(portInfo);
      } else if (mediumRiskPorts.includes(portInfo.port)) {
        risks.medium.push(portInfo);
      } else {
        risks.low.push(portInfo);
      }
    }

    return risks;
  }
}

export default new PortScanner();

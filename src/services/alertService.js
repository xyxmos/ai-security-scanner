import logger from './logger.js';
import axios from 'axios';
import EventEmitter from 'events';

/**
 * 告警服务
 */
class AlertService extends EventEmitter {
  constructor() {
    super();
    this.enableEmail = process.env.ENABLE_EMAIL_ALERTS === 'true';
    this.webhookUrl = process.env.WEBHOOK_URL;
    this.alertHistory = [];
  }

  /**
   * 发送告警
   */
  async sendAlert(alert) {
    const alertMessage = this.formatAlert(alert);
    
    // 记录到历史
    this.alertHistory.push({
      ...alert,
      sentAt: new Date()
    });

    // 保持最近1000条
    if (this.alertHistory.length > 1000) {
      this.alertHistory.shift();
    }

    logger.warn(`📢 告警: ${alertMessage}`);

    // 发送到webhook
    if (this.webhookUrl) {
      await this.sendWebhook(alert);
    }

    // 发送邮件
    if (this.enableEmail) {
      await this.sendEmail(alert);
    }

    // 触发事件
    this.emit('alert_sent', alert);
  }

  /**
   * 发送严重告警
   */
  async sendCriticalAlert(alert) {
    logger.error(`🚨 严重告警: ${this.formatAlert(alert)}`);
    
    // 严重告警总是尝试所有通知渠道
    const promises = [];
    
    if (this.webhookUrl) {
      promises.push(this.sendWebhook(alert, true));
    }
    
    promises.push(this.sendEmail(alert, true));
    
    await Promise.allSettled(promises);
    this.emit('critical_alert_sent', alert);
  }

  /**
   * 格式化告警消息
   */
  formatAlert(alert) {
    return `[${alert.severity.toUpperCase()}] ${alert.type}: ${alert.description}`;
  }

  /**
   * 发送Webhook通知
   */
  async sendWebhook(alert, isCritical = false) {
    try {
      const payload = {
        severity: alert.severity,
        type: alert.type,
        description: alert.description,
        timestamp: alert.timestamp,
        critical: isCritical,
        details: alert.details,
        source: alert.source
      };

      await axios.post(this.webhookUrl, payload, {
        timeout: 5000,
        headers: {
          'Content-Type': 'application/json'
        }
      });

      logger.debug('Webhook通知已发送');
    } catch (error) {
      logger.error(`Webhook发送失败: ${error.message}`);
    }
  }

  /**
   * 发送邮件通知
   */
  async sendEmail(alert, isCritical = false) {
    // 这里应该集成实际的邮件服务
    // 例如使用 nodemailer
    logger.debug('邮件通知功能待实现');
    
    // 示例代码:
    /*
    const nodemailer = require('nodemailer');
    const transporter = nodemailer.createTransporter({
      host: process.env.EMAIL_HOST,
      port: process.env.EMAIL_PORT,
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
      }
    });

    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: 'admin@example.com',
      subject: `${isCritical ? '🚨 严重' : '⚠️'} 安全告警: ${alert.type}`,
      text: this.formatAlert(alert),
      html: this.generateEmailHtml(alert)
    });
    */
  }

  /**
   * 生成邮件HTML
   */
  generateEmailHtml(alert) {
    return `
      <html>
        <body>
          <h2>安全告警</h2>
          <table>
            <tr><td><strong>类型:</strong></td><td>${alert.type}</td></tr>
            <tr><td><strong>严重性:</strong></td><td>${alert.severity}</td></tr>
            <tr><td><strong>描述:</strong></td><td>${alert.description}</td></tr>
            <tr><td><strong>时间:</strong></td><td>${alert.timestamp}</td></tr>
            ${alert.source ? `<tr><td><strong>来源:</strong></td><td>${alert.source}</td></tr>` : ''}
          </table>
          <h3>详细信息</h3>
          <pre>${JSON.stringify(alert.details, null, 2)}</pre>
        </body>
      </html>
    `;
  }

  /**
   * 获取告警历史
   */
  getHistory(limit = 100) {
    return this.alertHistory.slice(-limit).reverse();
  }

  /**
   * 获取统计信息
   */
  getStats() {
    const now = Date.now();
    const last24h = this.alertHistory.filter(a => 
      now - new Date(a.timestamp).getTime() < 24 * 60 * 60 * 1000
    );

    const bySeverity = last24h.reduce((acc, alert) => {
      acc[alert.severity] = (acc[alert.severity] || 0) + 1;
      return acc;
    }, {});

    return {
      total: this.alertHistory.length,
      last24h: last24h.length,
      bySeverity
    };
  }
}

export default new AlertService();

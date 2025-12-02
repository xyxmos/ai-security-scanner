#!/usr/bin/env node

import schedule from 'node-schedule';
import logger from './logger.js';
import portScanner from '../scanner/portScanner.js';
import intrusionDetector from '../ids/intrusionDetector.js';
import dotenv from 'dotenv';

dotenv.config();

/**
 * 任务调度服务
 */
class SchedulerService {
  constructor() {
    this.jobs = new Map();
    this.scanTargets = (process.env.SCAN_TARGETS || '').split(',').filter(Boolean);
    this.scanInterval = parseInt(process.env.SCAN_INTERVAL || 3600000); // 默认1小时
  }

  /**
   * 启动调度服务
   */
  start() {
    logger.info('📅 任务调度服务启动');

    // 定时扫描任务
    this.schedulePeriodicScan();

    // 定时清理旧数据
    this.scheduleCleanup();

    // 定时统计报告
    this.scheduleReports();
  }

  /**
   * 定时扫描
   */
  schedulePeriodicScan() {
    if (this.scanTargets.length === 0) {
      logger.warn('未配置扫描目标，跳过定时扫描');
      return;
    }

    // 每小时执行一次扫描
    const job = schedule.scheduleJob('0 * * * *', async () => {
      logger.info('开始定时扫描任务...');
      
      for (const target of this.scanTargets) {
        try {
          logger.info(`扫描目标: ${target}`);
          const result = await portScanner.quickScan(target);
          
          if (result.openPorts.length > 0) {
            logger.info(`发现 ${result.openPorts.length} 个开放端口`);
            
            // 评估风险
            const risks = portScanner.assessRisk(result.openPorts);
            if (risks.high.length > 0) {
              logger.warn(`发现 ${risks.high.length} 个高风险端口`);
            }
          }
        } catch (error) {
          logger.error(`扫描失败 ${target}: ${error.message}`);
        }
      }
      
      logger.info('定时扫描任务完成');
    });

    this.jobs.set('periodic_scan', job);
    logger.info(`已安排定时扫描任务 (每小时执行)`);
  }

  /**
   * 定时清理
   */
  scheduleCleanup() {
    // 每天凌晨2点清理旧数据
    const job = schedule.scheduleJob('0 2 * * *', () => {
      logger.info('开始清理旧数据...');
      
      // 清理7天前的告警
      intrusionDetector.clearOldAlerts(7 * 24 * 60 * 60 * 1000);
      
      logger.info('数据清理完成');
    });

    this.jobs.set('cleanup', job);
    logger.info('已安排定时清理任务 (每天 2:00 AM)');
  }

  /**
   * 定时报告
   */
  scheduleReports() {
    // 每天早上9点生成报告
    const job = schedule.scheduleJob('0 9 * * *', () => {
      logger.info('生成每日安全报告...');
      
      const stats = intrusionDetector.getStats();
      const alerts = intrusionDetector.getAlerts({ unhandled: true });
      
      logger.info(`每日报告:
        - 分析包数: ${stats.packetsAnalyzed}
        - 检测威胁: ${stats.threatsDetected}
        - 未处理告警: ${alerts.length}
      `);
    });

    this.jobs.set('daily_report', job);
    logger.info('已安排每日报告任务 (每天 9:00 AM)');
  }

  /**
   * 手动触发扫描
   */
  async triggerScan(target) {
    logger.info(`手动触发扫描: ${target}`);
    return await portScanner.quickScan(target);
  }

  /**
   * 停止调度服务
   */
  stop() {
    this.jobs.forEach((job, name) => {
      job.cancel();
      logger.info(`取消任务: ${name}`);
    });
    this.jobs.clear();
    logger.info('任务调度服务已停止');
  }

  /**
   * 获取任务状态
   */
  getJobStatus() {
    const status = [];
    this.jobs.forEach((job, name) => {
      status.push({
        name,
        nextInvocation: job.nextInvocation()
      });
    });
    return status;
  }
}

const schedulerService = new SchedulerService();

// 如果直接运行此文件
if (import.meta.url === `file://${process.argv[1]}`) {
  schedulerService.start();
  
  process.on('SIGINT', () => {
    logger.info('收到停止信号...');
    schedulerService.stop();
    process.exit(0);
  });
}

export default schedulerService;

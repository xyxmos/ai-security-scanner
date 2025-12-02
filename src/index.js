#!/usr/bin/env node

import dotenv from 'dotenv';
import { spawn } from 'child_process';
import chalk from 'chalk';
import logger from './services/logger.js';

dotenv.config();

console.log(chalk.cyan.bold(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║     🛡️  AI Security Scanner & Intrusion Detection 🛡️     ║
║                                                           ║
║     智能安全扫描与入侵检测系统                              ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
`));

logger.info('系统启动中...');

// 启动各个服务
const services = [];

// 1. 启动Web服务器
console.log(chalk.green('✓ 启动Web管理界面...'));
const webServer = spawn('node', ['src/web/server.js'], { 
  stdio: 'inherit',
  shell: true 
});
services.push({ name: 'Web服务器', process: webServer });

// 2. 启动监控服务
console.log(chalk.green('✓ 启动实时监控服务...'));
const monitor = spawn('node', ['src/services/monitor.js'], { 
  stdio: 'inherit',
  shell: true 
});
services.push({ name: '监控服务', process: monitor });

// 3. 启动调度服务
console.log(chalk.green('✓ 启动任务调度服务...'));
const scheduler = spawn('node', ['src/services/scheduler.js'], { 
  stdio: 'inherit',
  shell: true 
});
services.push({ name: '调度服务', process: scheduler });

console.log(chalk.cyan.bold('\n系统已启动! 🚀\n'));
console.log(chalk.yellow(`Web管理界面: http://localhost:${process.env.WEB_PORT || 8080}`));
console.log(chalk.yellow(`API端点: http://localhost:${process.env.PORT || 3000}/api`));
console.log(chalk.gray('\n按 Ctrl+C 停止系统\n'));

// 优雅关闭
process.on('SIGINT', () => {
  console.log(chalk.red('\n\n正在关闭系统...'));
  services.forEach(service => {
    console.log(chalk.gray(`关闭 ${service.name}...`));
    service.process.kill();
  });
  process.exit(0);
});

// 监听子进程退出
services.forEach(service => {
  service.process.on('exit', (code) => {
    if (code !== 0) {
      logger.error(`${service.name} 异常退出，代码: ${code}`);
    }
  });
});

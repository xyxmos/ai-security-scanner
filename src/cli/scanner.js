#!/usr/bin/env node

import { Command } from 'commander';
import chalk from 'chalk';
import portScanner from '../scanner/portScanner.js';
import logger from '../services/logger.js';

const program = new Command();

program
  .name('security-scanner')
  .description('AI安全扫描工具')
  .version('1.0.0');

program
  .command('scan')
  .description('扫描目标主机')
  .requiredOption('-t, --target <target>', '扫描目标 (IP或IP段)')
  .option('-p, --ports <ports>', '端口范围 (例: 1-1000)', '1-1000')
  .option('--type <type>', '扫描类型 (quick|full|nmap)', 'quick')
  .option('--timeout <ms>', '超时时间(毫秒)', '2000')
  .action(async (options) => {
    console.log(chalk.cyan.bold('\n🔍 开始安全扫描...\n'));
    console.log(chalk.gray(`目标: ${options.target}`));
    console.log(chalk.gray(`类型: ${options.type}\n`));

    try {
      let result;
      
      switch (options.type) {
        case 'full':
          result = await portScanner.fullScan(options.target, {
            timeout: parseInt(options.timeout)
          });
          break;
          
        case 'nmap':
          result = await portScanner.nmapScan(options.target);
          break;
          
        case 'range':
          const [start, end] = options.ports.split('-').map(Number);
          result = await portScanner.scanRange(options.target, start, end, {
            timeout: parseInt(options.timeout)
          });
          break;
          
        default:
          result = await portScanner.quickScan(options.target, {
            timeout: parseInt(options.timeout)
          });
      }

      // 显示结果
      console.log(chalk.green.bold('✓ 扫描完成\n'));
      console.log(chalk.yellow(`总扫描端口: ${result.totalScanned}`));
      console.log(chalk.green(`开放端口数: ${result.openPorts.length}`));
      
      if (result.openPorts.length > 0) {
        console.log(chalk.cyan.bold('\n开放端口列表:'));
        console.log(chalk.gray('─'.repeat(50)));
        
        result.openPorts.forEach(port => {
          console.log(chalk.white(`  ${port.port.toString().padEnd(6)} ${port.service || 'Unknown'}`));
        });
        
        // 风险评估
        const risks = portScanner.assessRisk(result.openPorts);
        
        if (risks.high.length > 0) {
          console.log(chalk.red.bold(`\n⚠️  高风险端口 (${risks.high.length}):`));
          risks.high.forEach(port => {
            console.log(chalk.red(`  ${port.port} - ${port.service}`));
          });
        }
        
        if (risks.medium.length > 0) {
          console.log(chalk.yellow.bold(`\n⚡ 中风险端口 (${risks.medium.length}):`));
          risks.medium.forEach(port => {
            console.log(chalk.yellow(`  ${port.port} - ${port.service}`));
          });
        }
      } else {
        console.log(chalk.gray('\n未发现开放端口'));
      }
      
      console.log(chalk.gray('\n' + '─'.repeat(50) + '\n'));
      
    } catch (error) {
      console.error(chalk.red(`\n✗ 扫描失败: ${error.message}\n`));
      process.exit(1);
    }
  });

program.parse();

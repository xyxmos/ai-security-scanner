module.exports = {
  apps: [{
    name: 'ai-security-scanner',
    script: './src/index.js',
    instances: 1,
    exec_mode: 'fork',
    autorestart: true,
    watch: false,
    max_memory_restart: '1G',
    env: {
      NODE_ENV: 'production',
      PORT: 3000,
      WEB_PORT: 8080
    },
    error_file: './logs/pm2-error.log',
    out_file: './logs/pm2-out.log',
    log_date_format: 'YYYY-MM-DD HH:mm:ss Z',
    merge_logs: true,
    // 自动重启配置
    min_uptime: '10s',
    max_restarts: 10,
    // 监听文件变化 (开发环境)
    ignore_watch: [
      'node_modules',
      'logs',
      'data',
      '.git'
    ]
  }]
};

// 连接到WebSocket
const socket = io();

// 页面元素
const elements = {
    uptime: document.getElementById('uptime'),
    packetsAnalyzed: document.getElementById('packets-analyzed'),
    threatsDetected: document.getElementById('threats-detected'),
    activeAlerts: document.getElementById('active-alerts'),
    cpuUsage: document.getElementById('cpu-usage'),
    memoryBar: document.getElementById('memory-bar'),
    memoryText: document.getElementById('memory-text'),
    cpuBar: document.getElementById('cpu-bar'),
    cpuText: document.getElementById('cpu-text'),
    alertsContainer: document.getElementById('alerts-container'),
    activityLog: document.getElementById('activity-log'),
    scanBtn: document.getElementById('scan-btn'),
    scanTarget: document.getElementById('scan-target'),
    scanType: document.getElementById('scan-type'),
    scanResult: document.getElementById('scan-result'),
    statusIndicator: document.getElementById('status-indicator'),
    statusText: document.getElementById('status-text')
};

// 威胁统计元素
const threatElements = {
    portScan: document.getElementById('threat-port-scan'),
    sql: document.getElementById('threat-sql'),
    ddos: document.getElementById('threat-ddos'),
    brute: document.getElementById('threat-brute')
};

// 初始化
let alertsCache = [];

// WebSocket事件处理
socket.on('connect', () => {
    log('已连接到服务器', 'info');
    elements.statusIndicator.classList.add('active');
    elements.statusText.textContent = '系统运行中';
});

socket.on('disconnect', () => {
    log('与服务器断开连接', 'error');
    elements.statusIndicator.classList.remove('active');
    elements.statusText.textContent = '连接断开';
});

socket.on('status', (data) => {
    updateStatus(data);
});

socket.on('threat', (alert) => {
    handleNewThreat(alert);
});

socket.on('metrics', (metrics) => {
    updateMetrics(metrics);
});

socket.on('scan_result', (result) => {
    displayScanResult(result);
});

socket.on('scan_error', (error) => {
    alert('扫描失败: ' + error.error);
    elements.scanBtn.disabled = false;
    elements.scanBtn.textContent = '开始扫描';
});

// 更新系统状态
function updateStatus(data) {
    if (data.isRunning !== undefined) {
        elements.statusIndicator.classList.toggle('active', data.isRunning);
    }
    
    if (data.ids) {
        elements.packetsAnalyzed.textContent = formatNumber(data.ids.packetsAnalyzed);
        elements.threatsDetected.textContent = formatNumber(data.ids.threatsDetected);
        elements.activeAlerts.textContent = formatNumber(data.ids.activeAlerts);
    }
}

// 更新系统指标
function updateMetrics(metrics) {
    if (metrics.cpu) {
        const cpuPercent = Math.round(metrics.cpu.usage);
        elements.cpuUsage.textContent = cpuPercent + '%';
        elements.cpuBar.style.width = cpuPercent + '%';
        elements.cpuText.textContent = cpuPercent + '%';
    }
    
    if (metrics.memory) {
        const memPercent = parseFloat(metrics.memory.usagePercent);
        elements.memoryBar.style.width = memPercent + '%';
        elements.memoryText.textContent = memPercent.toFixed(1) + '%';
    }
    
    if (metrics.uptime) {
        elements.uptime.textContent = formatUptime(metrics.uptime);
    }
}

// 处理新威胁
function handleNewThreat(alert) {
    log(`检测到威胁: ${alert.type} - ${alert.description}`, 'warn');
    
    // 添加到告警容器
    addAlertToUI(alert);
    
    // 更新统计
    updateThreatStats(alert.type);
    
    // 播放提示音（可选）
    playAlertSound(alert.severity);
}

// 添加告警到UI
function addAlertToUI(alert) {
    const alertEl = document.createElement('div');
    alertEl.className = `alert-item ${alert.severity}`;
    alertEl.innerHTML = `
        <div class="alert-header">
            <span class="alert-type">${formatAlertType(alert.type)}</span>
            <span class="alert-time">${formatTime(alert.timestamp)}</span>
        </div>
        <div class="alert-description">${alert.description}</div>
        ${alert.source ? `<div class="alert-source">来源: ${alert.source}</div>` : ''}
    `;
    
    // 移除空状态
    const emptyState = elements.alertsContainer.querySelector('.empty-state');
    if (emptyState) {
        emptyState.remove();
    }
    
    // 插入到顶部
    elements.alertsContainer.insertBefore(alertEl, elements.alertsContainer.firstChild);
    
    // 限制显示数量
    while (elements.alertsContainer.children.length > 20) {
        elements.alertsContainer.removeChild(elements.alertsContainer.lastChild);
    }
}

// 更新威胁统计
function updateThreatStats(type) {
    const mapping = {
        'port_scan': threatElements.portScan,
        'sql_injection': threatElements.sql,
        'ddos': threatElements.ddos,
        'brute_force': threatElements.brute
    };
    
    const element = mapping[type];
    if (element) {
        const current = parseInt(element.textContent) || 0;
        element.textContent = current + 1;
    }
}

// 扫描按钮事件
elements.scanBtn.addEventListener('click', async () => {
    const target = elements.scanTarget.value.trim();
    if (!target) {
        alert('请输入扫描目标');
        return;
    }
    
    elements.scanBtn.disabled = true;
    elements.scanBtn.textContent = '扫描中...';
    elements.scanResult.innerHTML = '<div style="text-align:center;padding:20px;">正在扫描...</div>';
    
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                target: target,
                type: elements.scanType.value
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            displayScanResult(data.result, data.risks);
            log(`扫描完成: ${target}`, 'info');
        } else {
            throw new Error(data.error || '扫描失败');
        }
    } catch (error) {
        alert('扫描失败: ' + error.message);
        elements.scanResult.innerHTML = '';
    } finally {
        elements.scanBtn.disabled = false;
        elements.scanBtn.textContent = '开始扫描';
    }
});

// 显示扫描结果
function displayScanResult(result, risks) {
    if (!result.openPorts || result.openPorts.length === 0) {
        elements.scanResult.innerHTML = '<div style="text-align:center;padding:20px;color:#666;">未发现开放端口</div>';
        return;
    }
    
    let html = `<div style="margin-bottom:10px;font-weight:600;">发现 ${result.openPorts.length} 个开放端口:</div>`;
    
    result.openPorts.forEach(port => {
        let riskClass = 'low-risk';
        if (risks) {
            if (risks.high.some(p => p.port === port.port)) riskClass = 'high-risk';
            else if (risks.medium.some(p => p.port === port.port)) riskClass = 'medium-risk';
        }
        
        html += `
            <div class="port-item ${riskClass}">
                <strong>端口 ${port.port}</strong> - ${port.service || 'Unknown'}
                ${port.version ? ` (${port.version})` : ''}
            </div>
        `;
    });
    
    elements.scanResult.innerHTML = html;
}

// 添加日志条目
function log(message, level = 'info') {
    const logEntry = document.createElement('div');
    logEntry.className = `log-entry ${level}`;
    logEntry.innerHTML = `
        <span class="log-time">${new Date().toLocaleTimeString()}</span>
        <span class="log-message">${message}</span>
    `;
    
    elements.activityLog.insertBefore(logEntry, elements.activityLog.firstChild);
    
    // 限制日志数量
    while (elements.activityLog.children.length > 50) {
        elements.activityLog.removeChild(elements.activityLog.lastChild);
    }
}

// 格式化函数
function formatNumber(num) {
    return (num || 0).toLocaleString();
}

function formatTime(timestamp) {
    const date = new Date(timestamp);
    return date.toLocaleTimeString('zh-CN', { 
        hour: '2-digit', 
        minute: '2-digit',
        second: '2-digit'
    });
}

function formatUptime(seconds) {
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    return `${hours}小时${minutes}分钟`;
}

function formatAlertType(type) {
    const names = {
        'port_scan': '端口扫描',
        'sql_injection': 'SQL注入',
        'xss': 'XSS攻击',
        'ddos': 'DDoS攻击',
        'brute_force': '暴力破解',
        'anomalousTraffic': '异常流量'
    };
    return names[type] || type;
}

function playAlertSound(severity) {
    // 可选: 添加声音提示
    if (severity === 'critical' && window.Audio) {
        // const audio = new Audio('/alert.mp3');
        // audio.play().catch(e => console.log('无法播放声音'));
    }
}

// 定期刷新数据
setInterval(async () => {
    try {
        const response = await fetch('/api/stats');
        const stats = await response.json();
        updateStatus(stats.monitor);
        
        // 更新威胁统计
        if (stats.ids) {
            elements.packetsAnalyzed.textContent = formatNumber(stats.ids.packetsAnalyzed);
            elements.threatsDetected.textContent = formatNumber(stats.ids.threatsDetected);
            elements.activeAlerts.textContent = formatNumber(stats.ids.activeAlerts);
        }
    } catch (error) {
        console.error('刷新数据失败:', error);
    }
}, 10000); // 每10秒

// 初始加载
log('系统初始化完成', 'info');

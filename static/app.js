class TeamsSecurityMonitor {
    constructor() {
        this.websocket = null;
        this.charts = {};
        this.isDemo = false;
        this.secretsData = [];
        this.init();
    }

    init() {
        this.setupEventListeners();
        this.connectWebSocket();
        this.updateStatus('System Ready');
    }

    setupEventListeners() {
        // Demo controls
        document.getElementById('startDemo')?.addEventListener('click', () => this.startDemo());
        document.getElementById('stopDemo')?.addEventListener('click', () => this.stopDemo());
        document.getElementById('refreshBtn')?.addEventListener('click', () => this.refreshData());
        
        // Data controls
        document.getElementById('clearData')?.addEventListener('click', () => this.clearData());
        document.getElementById('exportData')?.addEventListener('click', () => this.exportData());
        
        // Modal controls
        document.querySelector('.close')?.addEventListener('click', () => this.closeModal());
        window.addEventListener('click', (e) => {
            if (e.target.classList.contains('modal')) {
                this.closeModal();
            }
        });
    }

    connectWebSocket() {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/ws`;
        
        this.websocket = new WebSocket(wsUrl);
        
        this.websocket.onopen = () => {
            console.log('WebSocket connected');
            this.addActivity('success', 'WebSocket connection established');
        };
        
        this.websocket.onmessage = (event) => {
            const message = JSON.parse(event.data);
            this.handleWebSocketMessage(message);
        };
        
        this.websocket.onclose = () => {
            console.log('🔌 WebSocket disconnected');
            this.addActivity('warning', 'WebSocket connection lost - attempting reconnect...');
            setTimeout(() => this.connectWebSocket(), 3000);
        };
        
        this.websocket.onerror = (error) => {
            console.error('WebSocket error:', error);
            this.addActivity('danger', 'WebSocket connection error');
        };
    }

    handleWebSocketMessage(message) {
        switch (message.type) {
            case 'new_detection':
                this.handleNewDetection(message.data);
                break;
            case 'dashboard_update':
                this.updateDashboard(message.data);
                break;
        }
    }

    handleNewDetection(detection) {
        this.showToast(`${detection.type} detected from ${detection.user}`, 'error');
        this.addActivity('danger', `Secret detected: ${detection.type} in #${detection.channel}`);
        this.addDetectionToTable(detection);
    }

    updateDashboard(data) {
        // Update stats
        this.updateStats(data);
        
        // Update charts
        this.updateCharts(data);
        
        // Store data
        this.secretsData = data.recent_secrets || [];
    }

    updateStats(data) {
        document.querySelector('#totalSecrets .stat-number').textContent = data.total_secrets || 0;
        document.querySelector('#secretsToday .stat-number').textContent = data.secrets_today || 0;
        document.querySelector('#alertsSent .stat-number').textContent = data.alerts_sent || 0;
        document.querySelector('#systemStatus .stat-status').textContent = data.status || 'Active';
    }

    updateCharts(data) {
        this.updateTypeChart(data.secrets_by_type || {});
        this.updateChannelChart(data.secrets_by_channel || {});
    }

    updateTypeChart(data) {
        const canvas = document.getElementById('secretsTypeChart');
        const noDataDiv = document.getElementById('noTypeData');
        
        if (Object.keys(data).length === 0) {
            canvas.style.display = 'none';
            noDataDiv.style.display = 'block';
            return;
        }
        
        canvas.style.display = 'block';
        noDataDiv.style.display = 'none';
        
        if (this.charts.typeChart) {
            this.charts.typeChart.destroy();
        }
        
        const ctx = canvas.getContext('2d');
        this.charts.typeChart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: Object.keys(data),
                datasets: [{
                    data: Object.values(data),
                    backgroundColor: [
                        '#FF6384', '#36A2EB', '#FFCE56', '#4BC0C0',
                        '#9966FF', '#FF9F40', '#FF6B6B', '#4ECDC4',
                        '#45B7D1', '#96CEB4', '#FFEAA7', '#DDA0DD'
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        position: 'bottom'
                    }
                }
            }
        });
    }

    updateChannelChart(data) {
        const canvas = document.getElementById('secretsChannelChart');
        const noDataDiv = document.getElementById('noChannelData');
        
        if (Object.keys(data).length === 0) {
            canvas.style.display = 'none';
            noDataDiv.style.display = 'block';
            return;
        }
        
        canvas.style.display = 'block';
        noDataDiv.style.display = 'none';
        
        if (this.charts.channelChart) {
            this.charts.channelChart.destroy();
        }
        
        const ctx = canvas.getContext('2d');
        this.charts.channelChart = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: Object.keys(data),
                datasets: [{
                    label: 'Secrets Detected',
                    data: Object.values(data),
                    backgroundColor: '#36A2EB',
                    borderColor: '#1E88E5',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        display: false
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            stepSize: 1
                        }
                    }
                }
            }
        });
    }

    addDetectionToTable(detection) {
        const tbody = document.getElementById('secretsTableBody');
        const noSecretsRow = document.getElementById('noSecretsRow');
        
        // Remove "no secrets" row if it exists
        if (noSecretsRow) {
            noSecretsRow.remove();
        }
        
        // Create new row
        const row = document.createElement('tr');
        row.className = 'new-detection';
        row.setAttribute('data-severity', detection.severity);
        
        row.innerHTML = `
            <td>${new Date(detection.timestamp).toLocaleTimeString()}</td>
            <td><span class="secret-type">${detection.type}</span></td>
            <td>${detection.channel}</td>
            <td>${detection.user}</td>
            <td><code>${detection.masked_value}</code></td>
            <td><span class="severity severity-${detection.severity}">${detection.severity}</span></td>
            <td><button class="btn-small btn-view" onclick="monitor.viewSecret('${detection.id}')">👁️</button></td>
        `;
        
        tbody.insertBefore(row, tbody.firstChild);
        
        setTimeout(() => {
            row.classList.remove('new-detection');
        }, 2000);
        
        while (tbody.children.length > 20) {
            tbody.removeChild(tbody.lastChild);
        }
    }

    startDemo() {
        fetch('/api/start-demo', { method: 'POST' })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    this.isDemo = true;
                    this.updateStatus('🎭 Demo Running');
                    this.showToast('Demo started successfully!', 'success');
                    this.addActivity('success', 'Demo simulation started');
                    
                    document.getElementById('startDemo').disabled = true;
                    document.getElementById('stopDemo').disabled = false;
                }
            })
            .catch(error => {
                this.showToast('Failed to start demo', 'error');
                console.error('Error:', error);
            });
    }

    stopDemo() {
        fetch('/api/stop-demo', { method: 'POST' })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    this.isDemo = false;
                    this.updateStatus('Demo Ready');
                    this.showToast('Demo stopped', 'success');
                    this.addActivity('info', 'Demo simulation stopped');
                    
                    // Update button states
                    document.getElementById('startDemo').disabled = false;
                    document.getElementById('stopDemo').disabled = true;
                }
            })
            .catch(error => {
                this.showToast('Failed to stop demo', 'error');
                console.error('Error:', error);
            });
    }

    refreshData() {
        fetch('/api/secrets')
            .then(response => response.json())
            .then(data => {
                this.updateDashboard(data);
                this.showToast('Data refreshed', 'success');
            })
            .catch(error => {
                this.showToast('Failed to refresh data', 'error');
                console.error('Error:', error);
            });
    }

    clearData() {
        if (confirm('Are you sure you want to clear all detection data?')) {
            // In a real app, this would call an API
            location.reload();
        }
    }

    exportData() {
        if (this.secretsData.length === 0) {
            this.showToast('No data to export', 'warning');
            return;
        }
        
        const csv = this.convertToCSV(this.secretsData);
        this.downloadCSV(csv, 'secrets-detection-report.csv');
        this.showToast('Data exported successfully', 'success');
    }

    convertToCSV(data) {
        const headers = ['Timestamp', 'Type', 'Channel', 'User', 'Severity', 'Masked Value'];
        const rows = data.map(item => [
            new Date(item.timestamp).toISOString(),
            item.type,
            item.channel,
            item.user,
            item.severity,
            item.masked_value
        ]);
        
        return [headers, ...rows].map(row => 
            row.map(field => `"${field}"`).join(',')
        ).join('\n');
    }

    downloadCSV(csv, filename) {
        const blob = new Blob([csv], { type: 'text/csv' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        window.URL.revokeObjectURL(url);
    }

    viewSecret(secretId) {
        const secret = this.secretsData.find(s => s.id === secretId);
        if (!secret) return;
        
        const modal = document.getElementById('secretModal');
        const details = document.getElementById('secretDetails');
        
        details.innerHTML = `
            <div class="secret-detail">
                <h3>Detection Information</h3>
                <p><strong>ID:</strong> ${secret.id}</p>
                <p><strong>Type:</strong> ${secret.type}</p>
                <p><strong>Severity:</strong> <span class="severity severity-${secret.severity}">${secret.severity}</span></p>
                <p><strong>Channel:</strong> #${secret.channel}</p>
                <p><strong>User:</strong> ${secret.user}</p>
                <p><strong>Timestamp:</strong> ${new Date(secret.timestamp).toLocaleString()}</p>
                <p><strong>Masked Value:</strong> <code>${secret.masked_value}</code></p>
                <p><strong>Message Preview:</strong></p>
                <pre>${secret.message}</pre>
            </div>
        `;
        
        modal.style.display = 'block';
    }

    closeModal() {
        document.getElementById('secretModal').style.display = 'none';
    }

    updateStatus(status) {
        document.getElementById('statusIndicator').textContent = status;
    }

    addActivity(type, message) {
        const feed = document.getElementById('activityFeed');
        const activity = document.createElement('div');
        activity.className = `activity-item ${type}`;
        
        const now = new Date().toLocaleTimeString();
        activity.innerHTML = `
            <span class="activity-time">${now}</span>
            <span class="activity-message">${message}</span>
        `;
        
        feed.insertBefore(activity, feed.firstChild);
        
        // Keep only last 10 activities
        while (feed.children.length > 10) {
            feed.removeChild(feed.lastChild);
        }
    }

    showToast(message, type = 'success') {
        const container = document.getElementById('toastContainer');
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.textContent = message;
        
        container.appendChild(toast);
        
        setTimeout(() => {
            toast.remove();
        }, 3000);
    }
}

// Initialize dashboard with server data
function initializeDashboard(initialData) {
    window.monitor = new TeamsSecurityMonitor();
    
    // Update with initial data
    if (initialData) {
        window.monitor.updateDashboard(initialData);
    }
}

// Global function for viewing secrets (called from HTML)
function viewSecret(secretId) {
    window.monitor.viewSecret(secretId);
}

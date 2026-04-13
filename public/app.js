const socket = io();

// UI Elements
const startScanBtn = document.getElementById('startScanBtn');
const targetUrlInput = document.getElementById('targetUrl');
const progressBar = document.getElementById('progressBar');
const statusMsg = document.getElementById('statusMsg');
const logsContainer = document.getElementById('logs');
const resultsGrid = document.getElementById('resultsGrid');
const statLinks = document.getElementById('statLinks');
const statPorts = document.getElementById('statPorts');
const statVulns = document.getElementById('statVulns');
const downloadReportBtn = document.getElementById('downloadReportBtn');
const techBadges = document.getElementById('techBadges');

// Settings Elements
const checkSubdomains = document.getElementById('checkSubdomains');
const checkPorts = document.getElementById('checkPorts');
const checkFuzzing = document.getElementById('checkFuzzing');
const stealthMode = document.getElementById('stealthMode');

// New UI Elements
const viewHistoryBtn = document.getElementById('viewHistoryBtn');
const historyOverlay = document.getElementById('historyOverlay');
const historyList = document.getElementById('historyList');
const closeBtn = document.querySelector('.close-btn');
const tabBtns = document.querySelectorAll('.tab-btn');
const tabContents = document.querySelectorAll('.tab-content');
const subdomainsContainer = document.getElementById('subdomains');

let scanActive = false;
let vulnerabilityCount = 0;
let linkCount = 0;
let portCount = 0;
let vulnChart;

// Initialize Chart
function initChart() {
    const ctx = document.getElementById('vulnChart').getContext('2d');
    vulnChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [0, 0, 0, 0],
                backgroundColor: ['#ff4d4d', '#ff9933', '#ffcc00', '#33cc33'],
                borderWidth: 0,
                hoverOffset: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: { color: '#a0a0a0', font: { family: 'Outfit', size: 10 } }
                }
            }
        }
    });
}

function updateChart(severity) {
    const index = ['Critical', 'High', 'Medium', 'Low'].indexOf(severity);
    if (index !== -1) {
        vulnChart.data.datasets[0].data[index]++;
        vulnChart.update();
    }
}

initChart();

startScanBtn.addEventListener('click', () => {
    if (scanActive) return;

    const targetUrl = targetUrlInput.value.trim();
    if (!targetUrl) {
        alert('Please enter a valid URL');
        return;
    }

    // Capture Settings
    const settings = {
        enableSubdomains: checkSubdomains.checked,
        enablePorts: checkPorts.checked,
        enableFuzzing: checkFuzzing.checked,
        stealth: stealthMode.checked
    };

    // Reset UI
    vulnerabilityCount = 0;
    linkCount = 0;
    portCount = 0;
    statLinks.textContent = '0';
    statPorts.textContent = '0';
    statVulns.textContent = '0';
    resultsGrid.innerHTML = '';
    techBadges.innerHTML = '<span class="tech-badge placeholder">Detecting...</span>';
    
    // Reset Chart
    vulnChart.data.datasets[0].data = [0, 0, 0, 0];
    vulnChart.update();

    logsContainer.innerHTML = '<div class="log-entry system">Initializing Elite security handshake...</div>';
    subdomainsContainer.innerHTML = '<div class="empty-tab">Awaiting result...</div>';
    
    progressBar.style.width = '0%';
    statusMsg.textContent = 'Connecting to Elite Engine...';
    downloadReportBtn.disabled = true;

    // Start Scan
    scanActive = true;
    startScanBtn.disabled = true;
    startScanBtn.textContent = 'Scanning...';
    socket.emit('start-scan', { targetUrl, settings });
});

// Socket Events
socket.on('scan-status', (data) => {
    const maxLen = 80;
    const msg = data.message.length > maxLen ? data.message.substring(0, maxLen) + '...' : data.message;
    statusMsg.textContent = msg;
    statusMsg.title = data.message;
    progressBar.style.width = `${data.progress}%`;
});

socket.on('scan-log', (data) => {
    const entry = document.createElement('div');
    entry.className = `log-entry ${data.type}`;
    entry.textContent = `[${new Date().toLocaleTimeString()}] ${data.message}`;
    logsContainer.appendChild(entry);
    logsContainer.scrollTop = logsContainer.scrollHeight;

    if (data.message.includes('Crawling:')) {
        linkCount++;
        statLinks.textContent = linkCount;
    }
});

socket.on('scan-result', (data) => {
    if (data.type === 'vuln') {
        const vulns = data.data;
        vulnerabilityCount += vulns.length;
        statVulns.textContent = vulnerabilityCount;

        const emptyMsg = resultsGrid.querySelector('.empty-msg');
        if (emptyMsg) emptyMsg.remove();

        vulns.forEach(v => {
            updateChart(v.severity);
            const card = document.createElement('div');
            card.className = `vuln-card glass ${v.severity}`;
            
            const remediation = getRemediation(v.type);
            const poc = generatePoC(v);

            card.innerHTML = `
                <div class="vuln-header">
                    <h4>${v.type}</h4>
                    <span class="severity-tag ${v.severity.toLowerCase()}">${v.severity}</span>
                </div>
                <p>${v.details || `Vulnerability discovered in parameter <strong>${v.parameter}</strong>.`}</p>
                ${v.payload !== 'N/A' ? `<code>Payload: ${v.payload}</code>` : ''}
                
                <div class="remediation">
                    <h5>Remediation Advice</h5>
                    <p>${remediation}</p>
                </div>

                <div class="results-actions">
                    <button class="poc-btn" onclick="copyPoC('${poc}')">Copy PoC (curl)</button>
                    <span class="url-hint">URL: ${new URL(v.url).pathname}${new URL(v.url).search}</span>
                </div>
            `;
            resultsGrid.appendChild(card);
        });
    } else if (data.type === 'ports') {
        portCount = data.data.length;
        statPorts.textContent = portCount;
    } else if (data.type === 'subdomains') {
        const subs = data.data;
        if (subs.length > 0) {
            subdomainsContainer.innerHTML = '';
            subs.forEach(s => {
                const sCard = document.createElement('div');
                sCard.className = 'subdomain-card';
                sCard.innerHTML = `
                    <div class="host"><span class="status-dot online"></span>${s.subdomain}</div>
                    <div class="ip">${s.ip}</div>
                `;
                subdomainsContainer.appendChild(sCard);
            });
        }
    } else if (data.type === 'fingerprint') {
        const infra = data.data;
        techBadges.innerHTML = '';
        
        if (infra.server !== 'Unknown') addTechBadge(infra.server);
        if (infra.language !== 'Unknown') addTechBadge(infra.language);
        if (infra.cms !== 'Unknown') addTechBadge(infra.cms);
        infra.frameworks.forEach(f => addTechBadge(f));
        
        if (techBadges.innerHTML === '') {
            techBadges.innerHTML = '<span class="tech-badge">Generic Stack</span>';
        }
    }
});

function addTechBadge(text) {
    const badge = document.createElement('span');
    badge.className = 'tech-badge';
    badge.textContent = text;
    techBadges.appendChild(badge);
}

socket.on('scan-complete', (data) => {
    scanActive = false;
    startScanBtn.disabled = false;
    startScanBtn.textContent = 'Initialize Elite Scan';
    statusMsg.textContent = 'Elite Scan Completed Successfully.';
    progressBar.style.width = '100%';
    downloadReportBtn.disabled = false;

    const summary = document.createElement('div');
    summary.className = 'log-entry system summary-final';
    summary.innerHTML = `Audit Finished: ${data.summary.vulnerabilities} Risks | ${data.summary.openPorts} Ports.`;
    logsContainer.appendChild(summary);
});

// Helper Functions
function getRemediation(type) {
    const advice = {
        'XSS': 'Sanitize all user inputs on the server-side. Use libraries like DOMPurify or framework escaping.',
        'SQL Injection': 'Use Parameterized Queries for all database operations. Avoid raw concatentation.',
        'Path Traversal': 'Validate all file paths on the server. Do not allow ".." sequences in parameters.',
        'OS Command Injection': 'Avoid executing system commands based on user input. Use safer API alternatives.',
        'Open Redirect': 'Use an allow-list for redirects or require an authentication token before redirecting.',
        'Missing Security Header': 'Configure your server to send modern security headers (CSP, HSTS, etc).',
        'Sensitive Data Leakage': 'Remove exposed secrets/emails from the source code and rotate keys immediately.'
    };
    return advice[type] || 'Consult OWASP guides for this vulnerability type.';
}

function generatePoC(v) {
    if (v.payload === 'N/A') return `curl -I "${v.url}"`;
    return `curl -v "${v.url}"`;
}

window.copyPoC = (cmd) => {
    navigator.clipboard.writeText(cmd).then(() => {
        const btn = event.target;
        const originalText = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => btn.textContent = originalText, 1500);
    });
};


window.copyPoC = (cmd) => {
    navigator.clipboard.writeText(cmd).then(() => {
        alert('Proof-of-Concept curl command copied to clipboard!');
    });
};

// UI Interactions
tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        const tab = btn.dataset.tab;
        tabBtns.forEach(b => b.classList.remove('active'));
        tabContents.forEach(c => c.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(tab).classList.add('active');
    });
});

viewHistoryBtn.addEventListener('click', () => {
    socket.emit('get-history');
    historyOverlay.classList.add('active');
});

closeBtn.addEventListener('click', () => {
    historyOverlay.classList.remove('active');
});

window.onclick = (event) => {
    if (event.target == historyOverlay) {
        historyOverlay.classList.remove('active');
    }
};

socket.on('scan-error', (msg) => {
    scanActive = false;
    startScanBtn.disabled = false;
    startScanBtn.textContent = 'Initialize Scan';
    statusMsg.textContent = 'Error: ' + msg;
    progressBar.style.backgroundColor = 'var(--critical)';
    
    const entry = document.createElement('div');
    entry.className = 'log-entry warn';
    entry.textContent = `[ERROR] ${msg}`;
    logsContainer.appendChild(entry);
});

// Simple HTML Report Generation
downloadReportBtn.addEventListener('click', () => {
    const reportContent = `
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>AegisScanner Security Audit Report - ${new Date().toLocaleDateString()}</title>
            <style>
                body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; padding: 50px; line-height: 1.6; color: #333; max-width: 900px; margin: auto; }
                .header { border-bottom: 4px solid #1a1a1a; padding-bottom: 20px; margin-bottom: 40px; }
                .header h1 { margin: 0; color: #1a1a1a; font-size: 2.5rem; }
                .summary-box { background: #f8f9fa; padding: 20px; border-radius: 8px; margin-bottom: 30px; border: 1px solid #dee2e6; }
                .vuln-item { border: 1px solid #e0e0e0; border-left: 8px solid #ccc; padding: 25px; margin-bottom: 20px; border-radius: 4px; page-break-inside: avoid; }
                .Critical { border-left-color: #dc3545; }
                .High { border-left-color: #fd7e14; }
                .Medium { border-left-color: #ffc107; }
                .Low { border-left-color: #28a745; }
                .vuln-type { font-weight: bold; font-size: 1.2rem; margin-top: 0; }
                .severity-badge { display: inline-block; padding: 3px 10px; border-radius: 12px; font-size: 0.8rem; color: white; margin-bottom: 10px; font-weight: bold; }
                .Critical .severity-badge { background: #dc3545; }
                .High .severity-badge { background: #fd7e14; }
                .Medium .severity-badge { background: #ffc107; color: #212529; }
                .Low .severity-badge { background: #28a745; }
                code { background: #f1f3f5; padding: 2px 5px; border-radius: 3px; font-family: 'Courier New', Courier, monospace; word-break: break-all; }
                .remediation { margin-top: 15px; padding: 15px; background: #fff3cd; border-radius: 4px; border: 1px solid #ffeeba; }
                .remediation h5 { margin: 0 0 5px 0; color: #856404; }
                .footer { margin-top: 50px; font-size: 0.8rem; color: #6c757d; text-align: center; border-top: 1px solid #eee; padding-top: 20px; }
            </style>
        </head>
        <body>
            <div class="header">
                <h1>AegisScanner Security Report</h1>
                <p><strong>Target:</strong> ${targetUrlInput.value}</p>
                <p><strong>Date:</strong> ${new Date().toLocaleString()}</p>
            </div>

            <div class="summary-box">
                <h2>Executive Summary</h2>
                <p>A comprehensive security audit was performed on the target system. Below is a summary of the findings:</p>
                <ul>
                    <li><strong>Total Vulnerabilities:</strong> ${vulnerabilityCount}</li>
                    <li><strong>Internal Links Audited:</strong> ${linkCount}</li>
                    <li><strong>Active Services/Ports:</strong> ${portCount}</li>
                </ul>
            </div>

            <h2>Detailed Findings</h2>
            ${Array.from(resultsGrid.querySelectorAll('.vuln-card')).map(card => {
                const type = card.querySelector('h4').textContent;
                const severity = card.classList.contains('Critical') ? 'Critical' : 
                                 card.classList.contains('High') ? 'High' :
                                 card.classList.contains('Medium') ? 'Medium' : 'Low';
                const details = card.querySelector('p').textContent;
                const payload = card.querySelector('code') ? card.querySelector('code').textContent : 'N/A';
                const remediation = card.querySelector('.remediation p').textContent;
                const url = card.querySelectorAll('p')[card.querySelectorAll('p').length - 1].textContent;

                return `
                    <div class="vuln-item ${severity}">
                        <div class="severity-badge">${severity.toUpperCase()}</div>
                        <h3 class="vuln-type">${type}</h3>
                        <p><strong>Description:</strong> ${details}</p>
                        <p><strong>Detected Payload:</strong> <code>${payload}</code></p>
                        <p><strong>Affected URL:</strong> ${url}</p>
                        <div class="remediation">
                            <h5>Remediation Advice</h5>
                            <p>${remediation}</p>
                        </div>
                    </div>
                `;
            }).join('')}

            <div class="footer">
                <p>Generated by AegisScanner Elite Platform. © ${new Date().getFullYear()} Aegis Security.</p>
            </div>
        </body>
        </html>
    `;
    
    const blob = new Blob([reportContent], { type: 'text/html' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Aegis_Report_${new Date().getTime()}.html`;
    a.click();
});

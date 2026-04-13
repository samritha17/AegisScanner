const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');
const crawler = require('./scanner/crawler');
const vulnerabilities = require('./scanner/vulnerabilities');
const portScanner = require('./scanner/portScanner');
const headers = require('./scanner/headers');
const fuzzer = require('./scanner/fuzzer');
const subdomains = require('./scanner/subdomains');
const database = require('./scanner/database');
const sensitive = require('./scanner/sensitive');
const fingerprint = require('./scanner/fingerprint');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;

app.use(express.static(path.join(__dirname, 'public')));
app.use(express.json());

io.on('connection', (socket) => {
    console.log('Client connected:', socket.id);

    socket.on('start-scan', async (data) => {
        const { targetUrl, settings = {} } = data;
        let url;

        try {
            url = new URL(targetUrl);
        } catch (e) {
            socket.emit('scan-error', 'Invalid URL format');
            return;
        }

        socket.emit('scan-status', { message: `Initializing Elite Scan for ${url.origin}...`, progress: 5 });

        try {
            const vulnResults = [];
            const resultsData = {
                fingerprint: {},
                subdomains: [],
                ports: [],
                links: []
            };

            // 0. Infrastructure Fingerprinting (Always run if possible, very fast)
            socket.emit('scan-status', { message: 'Phase 0: Identifying infrastructure...', progress: 8 });
            const infra = await fingerprint.fingerprint(url.origin, (msg) => {
                socket.emit('scan-log', { type: 'info', message: msg });
            });
            resultsData.fingerprint = infra;
            socket.emit('scan-result', { type: 'fingerprint', data: infra });

            // 1. Subdomain Discovery
            if (settings.enableSubdomains !== false) {
                socket.emit('scan-status', { message: 'Phase 1: Discovering subdomains...', progress: 15 });
                const discoveredSubdomains = await subdomains.discover(url.hostname, (msg) => {
                    socket.emit('scan-log', { type: 'info', message: msg });
                });
                resultsData.subdomains = discoveredSubdomains;
                socket.emit('scan-result', { type: 'subdomains', data: discoveredSubdomains });
            }

            // 2. URL Crawling
            socket.emit('scan-status', { message: 'Phase 2: Crawling target for links...', progress: 25 });
            const links = await crawler.crawl(url.origin, (msg) => {
                socket.emit('scan-log', { type: 'info', message: msg });
            });
            resultsData.links = links;
            socket.emit('scan-status', { message: `Found ${links.length} internal links.`, progress: 35 });

            // 3. Port Scanning
            if (settings.enablePorts !== false) {
                socket.emit('scan-status', { message: 'Phase 3: Scanning common ports...', progress: 40 });
                const openPorts = await portScanner.scan(url.hostname, (msg) => {
                    socket.emit('scan-log', { type: 'info', message: msg });
                });
                resultsData.ports = openPorts;
                socket.emit('scan-result', { type: 'ports', data: openPorts });
            }

            // 4. Header Analysis
            socket.emit('scan-status', { message: 'Phase 4: Analyzing security headers...', progress: 45 });
            const headerResults = await headers.checkHeaders(url.origin, (msg) => {
                socket.emit('scan-log', { type: 'info', message: msg });
            });
            if (headerResults.length > 0) {
                vulnResults.push(...headerResults);
                socket.emit('scan-result', { type: 'vuln', data: headerResults });
            }

            // 5. Directory Fuzzing
            if (settings.enableFuzzing !== false) {
                socket.emit('scan-status', { message: 'Phase 5: Fuzzing for hidden directories...', progress: 55 });
                const fuzzResults = await fuzzer.fuzz(url.origin, (msg) => {
                    socket.emit('scan-log', { type: 'info', message: msg });
                });
                if (fuzzResults.length > 0) {
                    vulnResults.push(...fuzzResults);
                    socket.emit('scan-result', { type: 'vuln', data: fuzzResults });
                }
            }

            // 6. Deep Vulnerability Scanning
            socket.emit('scan-status', { message: 'Phase 6: Deep testing for vulnerabilities...', progress: 65 });
            const totalLinks = links.length;
            let current = 0;

            for (const link of links) {
                current++;
                const progress = 65 + Math.floor((current / totalLinks) * 30);
                socket.emit('scan-status', { message: `Testing ${link}...`, progress });
                
                // SQLi, XSS, Path Traversal, Cmd Injection
                const results = await vulnerabilities.scanLink(link, (msg) => {
                    socket.emit('scan-log', { type: 'warn', message: msg });
                });
                
                if (results.length > 0) {
                    vulnResults.push(...results);
                    socket.emit('scan-result', { type: 'vuln', data: results });
                }

                // Sensitive Data Scan
                const sensitiveResults = await sensitive.scanSensitiveData(link, (msg) => {
                    socket.emit('scan-log', { type: 'warn', message: msg });
                });

                if (sensitiveResults.length > 0) {
                    vulnResults.push(...sensitiveResults);
                    socket.emit('scan-result', { type: 'vuln', data: sensitiveResults });
                }
            }


            const summary = {
                linksFound: links.length,
                openPorts: resultsData.ports.length,
                vulnerabilities: vulnResults.length,
                techStack: resultsData.fingerprint
            };

            // Save to Database
            await database.saveScan({
                targetUrl: url.origin,
                summary: summary,
                findings: vulnResults
            }).catch(err => console.error('DB Save error:', err));

            socket.emit('scan-status', { message: 'Elite Scan complete!', progress: 100 });
            socket.emit('scan-complete', { summary });

        } catch (error) {
            console.error(error);
            socket.emit('scan-error', `Scan failed: ${error.message}`);
        }
    });

    socket.on('get-history', async () => {
        try {
            const history = await database.getHistory();
            socket.emit('history-data', history);
        } catch (err) {
            socket.emit('scan-error', 'Failed to fetch history');
        }
    });

    socket.on('disconnect', () => {
        console.log('Client disconnected');
    });
});

server.listen(PORT, () => {
    console.log(`AegisScanner running at http://localhost:${PORT}`);
});

const portscanner = require('portscanner');

const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080];

async function scan(host, log) {
    const results = [];
    log(`Starting port scan on ${host}...`);

    for (const port of COMMON_PORTS) {
        try {
            const status = await portscanner.checkPortStatus(port, host);
            if (status === 'open') {
                log(`[OPEN] Port ${port} is active.`);
                results.push({ port, status: 'open', service: getService(port) });
            }
        } catch (error) {
            // Silently fail for individual ports
        }
    }

    log(`Port scan completed. Found ${results.length} open ports.`);
    return results;
}

function getService(port) {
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
        8080: 'HTTP-Proxy'
    };
    return services[port] || 'Unknown';
}

module.exports = { scan };

const axios = require('axios');

const COMMON_PATHS = [
    'admin', 'administrator', 'login', 'config', 'backup', 'db', 'sql', 'test',
    '.env', '.git/config', '.git/index', 'composer.json', 'package.json', 'package-lock.json',
    'phpinfo.php', 'setup.php', 'config.php', 'wp-admin', 'wp-config.php', 'robots.txt',
    'sitemap.xml', 'uploads', 'files', 'temp', 'tmp', 'node_modules', 'dist', 'build',
    '.vscode', '.idea', 'Dockerfile', 'docker-compose.yml', 'secret'
];

async function fuzz(baseUrl, log) {
    const results = [];
    log(`Starting directory fuzzing on ${baseUrl}...`);

    for (const path of COMMON_PATHS) {
        const target = `${baseUrl.endsWith('/') ? baseUrl : baseUrl + '/'}${path}`;
        try {
            // Use HEAD request first to save bandwidth
            const response = await axios.head(target, { 
                timeout: 3000,
                validateStatus: null // Capture all status codes
            });

            if (response.status === 200 || response.status === 403) {
                const statusType = response.status === 200 ? 'OPEN' : 'FORBIDDEN (Access Denied)';
                log(`[!] DISCOVERED: /${path} [Status: ${statusType}]`);
                
                results.push({
                    type: 'Sensitive Path Discovered',
                    parameter: path,
                    payload: 'N/A',
                    url: target,
                    severity: response.status === 200 ? 'Medium' : 'Low',
                    details: `Discovered a potentially sensitive directory or file: /${path}. This could lead to information disclosure.`
                });
            }
        } catch (error) {
            // Path likely doesn't exist or server blocked request
        }
    }

    log(`Fuzzing completed. Found ${results.length} sensitive paths.`);
    return results;
}

module.exports = { fuzz };

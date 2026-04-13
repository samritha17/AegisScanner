const axios = require('axios');

async function checkHeaders(url, log) {
    const results = [];
    log(`Analyzing security headers for ${url}...`);

    try {
        const response = await axios.get(url, { timeout: 5000 });
        const headers = response.headers;

        const securityHeaders = [
            { name: 'content-security-policy', desc: 'Content Security Policy (CSP)' },
            { name: 'strict-transport-security', desc: 'HSTS (Strict Transport Security)' },
            { name: 'x-frame-options', desc: 'X-Frame-Options (Clickjacking protection)' },
            { name: 'x-content-type-options', desc: 'X-Content-Type-Options' },
            { name: 'referrer-policy', desc: 'Referrer Policy' }
        ];

        securityHeaders.forEach(header => {
            if (!headers[header.name]) {
                log(`[!] MISSING: ${header.desc}`);
                results.push({
                    type: 'Missing Security Header',
                    parameter: header.name,
                    payload: 'N/A',
                    url: url,
                    severity: 'Medium',
                    details: `The server does not send the ${header.desc} header, which helps protect against various attacks.`
                });
            } else {
                log(`[✓] FOUND: ${header.desc}`);
            }
        });

        // Check for Server header (Information disclosure)
        if (headers['server']) {
            results.push({
                type: 'Information Disclosure',
                parameter: 'Server Header',
                payload: headers['server'],
                url: url,
                severity: 'Low',
                details: `The Server header reveals information about the back-end technology: ${headers['server']}`
            });
        }

    } catch (error) {
        log(`Header analysis failed: ${error.message}`);
    }

    return results;
}

module.exports = { checkHeaders };

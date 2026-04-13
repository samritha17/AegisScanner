const axios = require('axios');
const cheerio = require('cheerio');

async function fingerprint(targetUrl, logCallback) {
    const results = {
        server: 'Unknown',
        language: 'Unknown',
        cms: 'Unknown',
        frameworks: []
    };

    try {
        logCallback(`Fingerprinting infrastructure for ${targetUrl}...`);
        
        // Initial request to get headers and body
        const response = await axios.get(targetUrl, { 
            headers: { 'User-Agent': 'AegisScanner/2.0' },
            timeout: 5000,
            validateStatus: false
        });

        const headers = response.headers;
        const body = response.data;
        const $ = cheerio.load(body);

        // 1. Detect Server
        if (headers['server']) {
            results.server = headers['server'];
            logCallback(`Server detected: ${results.server}`);
        }

        // 2. Detect Language / Runtime
        if (headers['x-powered-by']) {
            results.language = headers['x-powered-by'];
            logCallback(`Platform detected: ${results.language}`);
        } else if (body.includes('.php')) {
            results.language = 'PHP (Inferred)';
        } else if (body.includes('.jsp') || headers['x-runtime']) {
            results.language = 'Java/Ruby (Inferred)';
        }

        // 3. Detect CMS
        const generator = $('meta[name="generator"]').attr('content');
        if (generator) {
            results.cms = generator;
            logCallback(`CMS detected (via meta): ${results.cms}`);
        } else {
            // Check common paths for WordPress, Drupal, etc.
            const cmsPaths = [
                { name: 'WordPress', path: '/wp-login.php' },
                { name: 'Drupal', path: '/core/install.php' },
                { name: 'Joomla', path: '/administrator/' }
            ];

            for (const item of cmsPaths) {
                try {
                    const check = await axios.get(`${targetUrl}${item.path}`, { timeout: 2000, validateStatus: false });
                    if (check.status === 200 || check.status === 403) {
                        results.cms = item.name;
                        logCallback(`CMS identified: ${results.cms}`);
                        break;
                    }
                } catch (e) { /* ignore */ }
            }
        }

        // 4. Detect Frameworks
        if (body.includes('_next/') || body.includes('__NEXT_DATA__')) {
            results.frameworks.push('Next.js');
        }
        if (body.includes('react') || body.includes('react-dom')) {
            results.frameworks.push('React');
        }
        if (body.includes('webpack')) {
            results.frameworks.push('Webpack');
        }
        if (headers['x-aspnet-version'] || headers['x-aspnetmvc-version']) {
            results.frameworks.push('ASP.NET');
        }

        if (results.frameworks.length > 0) {
            logCallback(`Frameworks detected: ${results.frameworks.join(', ')}`);
        }

    } catch (error) {
        logCallback(`Fingerprinting error: ${error.message}`);
    }

    return results;
}

module.exports = { fingerprint };

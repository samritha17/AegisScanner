const axios = require('axios');

const PATTERNS = {
    'AWS Access Key': /AKIA[0-9A-Z]{16}/g,
    'AWS Secret Key': /[0-9a-zA-Z]{40}/g, // Note: This can have false positives, usually paired with AKIA
    'Google API Key': /AIza[0-9A-Za-z\\-_]{35}/g,
    'GitHub PAT': /gh[opr]_[a-zA-Z0-9]{36}/g,
    'Private Email': /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    'JWT Token': /ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*/g,
    'Slack Webhook': /https:\/\/hooks.slack.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Z0-9]+/g,
    'Firebase URL': /[a-z0-9.-]+\.firebaseio\.com/g
};

async function scanSensitiveData(url, log) {
    const results = [];
    try {
        const response = await axios.get(url, { 
            timeout: 5000,
            headers: { 'User-Agent': 'AegisScanner/Elite' }
        });
        
        const content = response.data;
        if (typeof content !== 'string') return [];

        for (const [name, regex] of Object.entries(PATTERNS)) {
            const matches = content.match(regex);
            if (matches) {
                // Deduplicate matches
                const uniqueMatches = [...new Set(matches)];
                
                uniqueMatches.forEach(match => {
                    // Special filtering for AWS Secret to reduce noise if not in context
                    if (name === 'AWS Secret Key' && !content.includes('AKIA')) return;

                    log(`[!] SENSITIVE DATA LEAKAGE: Found ${name} on ${url}`);
                    
                    results.push({
                        type: 'Sensitive Data Leakage',
                        parameter: name,
                        payload: match.length > 20 ? match.substring(0, 10) + '...' + match.substring(match.length - 5) : match,
                        url: url,
                        severity: (name.includes('Key') || name.includes('PAT') || name.includes('Token')) ? 'Critical' : 'Medium',
                        details: `Discovered a potential ${name} exposed in the page source. This could allow unauthorized access to services.`
                    });
                });
            }
        }
    } catch (error) {
        // Silently skip if page can't be fetched again
    }
    return results;
}

module.exports = { scanSensitiveData };

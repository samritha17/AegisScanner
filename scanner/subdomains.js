const axios = require('axios');
const dns = require('dns').promises;

const COMMON_SUBDOMAINS = [
    'www', 'dev', 'staging', 'test', 'api', 'admin', 'portal', 'm', 'blog',
    'shop', 'mail', 'vpn', 'remote', 'support', 'docs', 'app'
];

async function discover(domain, log) {
    const results = [];
    const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
    
    log(`Starting subdomain discovery for ${cleanDomain}...`);

    for (const sub of COMMON_SUBDOMAINS) {
        const target = `${sub}.${cleanDomain}`;
        try {
            // Passive check via DNS
            const addresses = await dns.resolve(target).catch(() => []);
            
            if (addresses.length > 0) {
                log(`[+] DISCOVERED SUBDOMAIN: ${target} (${addresses[0]})`);
                
                // Active check via HTTP to see if it's reachable
                try {
                    const response = await axios.get(`http://${target}`, { timeout: 3000, validateStatus: null });
                    results.push({
                        subdomain: target,
                        ip: addresses[0],
                        status: response.status,
                        reachable: true
                    });
                } catch (e) {
                    results.push({
                        subdomain: target,
                        ip: addresses[0],
                        status: 'N/A',
                        reachable: false
                    });
                }
            }
        } catch (error) {
            // Subdomain doesn't exist
        }
    }

    log(`Subdomain discovery completed. Found ${results.length} active subdomains.`);
    return results;
}

module.exports = { discover };

const axios = require('axios');
const cheerio = require('cheerio');

async function crawl(baseUrl, log) {
    const visited = new Set();
    const queue = [baseUrl];
    const internalLinks = new Set();
    const maxDepth = 2; // Limit depth for "Mini" version
    let currentDepth = 0;

    log(`Starting crawl on ${baseUrl}`);

    while (queue.length > 0 && visited.size < 20) { // Limit to 20 links for demo/mini version
        const url = queue.shift();
        if (visited.has(url)) continue;
        visited.add(url);

        try {
            log(`Crawling: ${url}`);
            const response = await axios.get(url, { 
                timeout: 5000,
                headers: { 'User-Agent': 'AegisScanner/1.0' }
            });
            const $ = cheerio.load(response.data);

            $('a').each((i, el) => {
                let href = $(el).attr('href');
                if (!href) return;

                try {
                    const absoluteUrl = new URL(href, baseUrl).href;
                    if (absoluteUrl.startsWith(baseUrl) && !visited.has(absoluteUrl)) {
                        internalLinks.add(absoluteUrl);
                        queue.push(absoluteUrl);
                    }
                } catch (e) {
                    // Ignore invalid URLs
                }
            });
        } catch (error) {
            log(`Failed to crawl ${url}: ${error.message}`);
        }
    }

    log(`Crawl completed. Found ${internalLinks.size} links.`);
    return Array.from(internalLinks);
}

module.exports = { crawl };

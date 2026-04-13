const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const dbPath = process.env.DB_PATH || path.join(__dirname, '..', 'scans.db');
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
    // Create Scans Table
    db.run(`CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_url TEXT,
        scan_date DATETIME DEFAULT CURRENT_TIMESTAMP,
        links_found INTEGER,
        ports_found INTEGER,
        vulns_found INTEGER
    )`);

    // Create Vulnerabilities Table
    db.run(`CREATE TABLE IF NOT EXISTS vulnerabilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER,
        type TEXT,
        severity TEXT,
        parameter TEXT,
        payload TEXT,
        url TEXT,
        details TEXT,
        FOREIGN KEY(scan_id) REFERENCES scans(id)
    )`);
});

function saveScan(data) {
    return new Promise((resolve, reject) => {
        const { targetUrl, summary, findings } = data;
        
        db.run(`INSERT INTO scans (target_url, links_found, ports_found, vulns_found) VALUES (?, ?, ?, ?)`,
            [targetUrl, summary.linksFound, summary.openPorts, summary.vulnerabilities],
            function(err) {
                if (err) return reject(err);
                const scanId = this.lastID;

                if (findings && findings.length > 0) {
                    const stmt = db.prepare(`INSERT INTO vulnerabilities (scan_id, type, severity, parameter, payload, url, details) VALUES (?, ?, ?, ?, ?, ?, ?)`);
                    findings.forEach(v => {
                        stmt.run([scanId, v.type, v.severity, v.parameter, v.payload, v.url, v.details]);
                    });
                    stmt.finalize();
                }
                resolve(scanId);
            }
        );
    });
}

function getHistory() {
    return new Promise((resolve, reject) => {
        db.all(`SELECT * FROM scans ORDER BY scan_date DESC LIMIT 10`, (err, rows) => {
            if (err) return reject(err);
            resolve(rows);
        });
    });
}

module.exports = { saveScan, getHistory };

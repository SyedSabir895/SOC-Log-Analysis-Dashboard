-- Top 10 attacking IPs
SELECT source_ip, COUNT(*) AS failed_attempts
FROM ssh_events
WHERE event_type = 'FAILED_PASSWORD'
GROUP BY source_ip
ORDER BY failed_attempts DESC
LIMIT 10;

-- Most targeted usernames
SELECT username, COUNT(*) AS attempts
FROM ssh_events
WHERE event_type IN ('FAILED_PASSWORD', 'INVALID_USER')
GROUP BY username
ORDER BY attempts DESC
LIMIT 10;

-- Attacks per hour
SELECT EXTRACT(HOUR FROM timestamp) AS hour, COUNT(*) AS events
FROM ssh_events
WHERE event_type = 'FAILED_PASSWORD'
GROUP BY hour
ORDER BY hour;

-- Alerts by severity
SELECT severity, COUNT(*) AS alerts
FROM alerts
GROUP BY severity;
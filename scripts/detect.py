import pandas as pd

ev = pd.read_csv("data/processed/ssh_events.csv", parse_dates=["timestamp"])
alerts = []

# Rule 1: brute force = 5 or more failed logins from one IP within 10 minutes
fails = ev[ev.event_type == "FAILED_PASSWORD"].sort_values("timestamp")
for ip, g in fails.groupby("source_ip"):
    counts = g.set_index("timestamp").rolling("10min")["event_type"].count()
    if counts.max() >= 5:
        alerts.append({"source_ip": ip, "rule": "SSH Brute Force",
                       "severity": "High" if counts.max() >= 20 else "Medium",
                       "first_seen": g.timestamp.min(), "last_seen": g.timestamp.max(),
                       "attempts": len(g)})

# Rule 2: success after failures = possible compromised account (Critical)
ok = ev[ev.event_type == "ACCEPTED"]
for _, r in ok.iterrows():
    prior = fails[(fails.source_ip == r.source_ip) & (fails.timestamp < r.timestamp)]
    if len(prior) >= 3:
        alerts.append({"source_ip": r.source_ip, "rule": "Login Success After Failures",
                       "severity": "Critical", "first_seen": prior.timestamp.min(),
                       "last_seen": r.timestamp, "attempts": len(prior)})

# Rule 3: username enumeration = 5 or more different invalid usernames from one IP
inv = ev[ev.event_type == "INVALID_USER"].groupby("source_ip").agg(
    users=("username", "nunique"), first_seen=("timestamp", "min"), last_seen=("timestamp", "max"))
for ip, r in inv[inv.users >= 5].iterrows():
    alerts.append({"source_ip": ip, "rule": "Username Enumeration", "severity": "Medium",
                   "first_seen": r.first_seen, "last_seen": r.last_seen, "attempts": r.users})

pd.DataFrame(alerts).to_csv("data/processed/alerts.csv", index=False)
print(pd.DataFrame(alerts)["severity"].value_counts())
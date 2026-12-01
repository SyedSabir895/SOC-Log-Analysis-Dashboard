import re
import pandas as pd

PATTERNS = {
    # \s+ before the username: attackers sometimes send names with a leading space ("Invalid user  0101")
    "FAILED_PASSWORD": re.compile(r"Failed password for (?:invalid user\s+)?(?P<user>\S+) from (?P<ip>[\d.]+)"),
    "ACCEPTED":        re.compile(r"Accepted password for\s+(?P<user>\S+) from (?P<ip>[\d.]+)"),
    "INVALID_USER":    re.compile(r"Invalid user\s+(?P<user>\S+) from (?P<ip>[\d.]+)"),
    # The IP comes before the warning text: "... [1.2.3.4] failed - POSSIBLE BREAK-IN ATTEMPT!"
    "BREAKIN_ATTEMPT": re.compile(r"\[(?P<ip>[\d.]+)\] failed - POSSIBLE BREAK-IN ATTEMPT"),
}
LINE = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\s\S+:\s(?P<msg>.*)$")
# syslog collapses identical lines: "message repeated 5 times: [ Failed password ... ]"
REPEATED = re.compile(r"message repeated (?P<n>\d+) times")

rows = []
with open("data/raw/OpenSSH_2k.log", encoding="utf-8", errors="ignore") as f:
    for line in f:
        m = LINE.match(line.strip())
        if not m:
            continue
        for event, pat in PATTERNS.items():
            p = pat.search(m["msg"])
            if p:
                r = REPEATED.search(m["msg"])
                count = int(r["n"]) if r else 1
                for _ in range(count):
                    rows.append({
                        "timestamp": pd.to_datetime("2025 " + m["ts"], format="%Y %b %d %H:%M:%S"),
                        "event_type": event,
                        "username": p.groupdict().get("user"),
                        "source_ip": p["ip"],
                    })
                break

# No drop_duplicates(): two attempts in the same second from one IP are real, separate events.
df = pd.DataFrame(rows)
df.to_csv("data/processed/ssh_events.csv", index=False)
print(df["event_type"].value_counts())
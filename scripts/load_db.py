"""Load the processed CSVs into PostgreSQL (soc_db) so they can be queried with SQL."""
import pandas as pd
from sqlalchemy import create_engine

# Local Docker Postgres (tickethub-postgres container). Dev-only credentials.
# Port 5433: the container is published on 5433 because a native Windows PostgreSQL already uses 5432.
engine = create_engine("postgresql://tickethub:tickethub@localhost:5433/soc_db")

events = pd.read_csv("data/processed/ssh_events.csv", parse_dates=["timestamp"])
alerts = pd.read_csv("data/processed/alerts.csv", parse_dates=["first_seen", "last_seen"])

# if_exists="replace" recreates the tables, so re-running after regenerating the CSVs is safe.
events.to_sql("ssh_events", engine, if_exists="replace", index=False)
alerts.to_sql("alerts", engine, if_exists="replace", index=False)

print(f"loaded ssh_events: {len(events)} rows, alerts: {len(alerts)} rows")

import json
from collections import defaultdict
from datetime import datetime

# -----------------------------
# Load events
# -----------------------------
with open("events.json", "r") as file:
    events = json.load(file)

# -----------------------------
# Convert timestamps
# -----------------------------
for event in events:
    event["timestamp"] = datetime.strptime(
        event["timestamp"],
        "%Y-%m-%d %H:%M:%S"
    )

# -----------------------------
# Group events by user
# -----------------------------
users = defaultdict(list)

for event in events:
    users[event["user"]].append(event)

alerts = []

# -----------------------------
# Correlation Engine
# -----------------------------
for user, logs in users.items():

    failed = 0
    success = False

    for log in logs:

        if log["event"] == "FAILED_LOGIN":
            failed += 1

        if log["event"] == "SUCCESSFUL_LOGIN":
            success = True

    if failed >= 3 and success:
        alerts.append(
            f"[HIGH] Possible Brute Force Attack on {user}"
        )

# -----------------------------
# Print alerts
print("===== ALERTS =====")

for alert in alerts:
    print(alert)

# -----------------------------
# Save alerts
# -----------------------------
with open("alerts.txt", "w") as f:
    for alert in alerts:
        f.write(alert + "\n") 



















How It Works   
Step 1  Read

events.json

   ↓

Python converts it into

List  Step 2

Group users

alice

FAILED

FAILED

FAILED

SUCCESS
bob

FILE_DELETED



Step 3   Check rules

failed >=3 ?

YES
successful login?

YES

↓

Generate Alert

HIGH
Possible Brute Force
Project Version 2 (Intermediate)

Instead of only checking counts...

Check time.

10:00 Failed

10:01 Failed

10:02 Failed

10:03 Success

All happened within

5 minutes

Alert.

But if

Monday

Tuesday

Wednesday

Don't alert.


Use multiple rules.

Rule Engine

IF

FAILED_LOGIN >=5

AND

SUCCESS_LOGIN <=2 minutes

THEN

HIGH ALERT

Instead of hardcoding rules.

Project Version 4 (Very Advanced)

Store rules in JSON.

Example

[
  {
    "name":"Brute Force",
    "events":["FAILED_LOGIN","SUCCESSFUL_LOGIN"],
    "failed":3,
    "severity":"HIGH"
  },

  {
    "name":"Insider Threat",
    "events":["LOGIN","FILE_DELETED"],
    "severity":"CRITICAL"
  }
]

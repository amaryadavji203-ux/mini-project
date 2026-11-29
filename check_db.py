import sqlite3

conn = sqlite3.connect("honeypot.db")
cursor = conn.cursor()

print("\n===== HONEYSHIELD DATABASE =====\n")

cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cursor.fetchall()

print("Tables:")
for table in tables:
    print("-", table[0])

print("\n===== EVENTS =====\n")

cursor.execute("""
    SELECT id, timestamp, source_ip, destination_port, protocol, service, event
    FROM events
    ORDER BY id DESC
""")

rows = cursor.fetchall()

if rows:
    for row in rows:
        print(row)
else:
    print("No events found.")

conn.close()
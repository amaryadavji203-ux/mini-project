import sqlite3
from datetime import datetime


class Database:

    def __init__(self, db_name="honeypot.db"):
        self.db_name = db_name
        self.create_tables()

    def connect(self):
        return sqlite3.connect(self.db_name)

    def create_tables(self):

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                source_port INTEGER,
                destination_port INTEGER,
                protocol TEXT,
                service TEXT,
                event TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                port INTEGER,
                event TEXT,
                severity TEXT,
                status TEXT
            )
        """)

        conn.commit()
        conn.close()

    def add_event(
        self,
        source_ip,
        source_port,
        destination_port,
        protocol,
        service,
        event
    ):

        conn = self.connect()
        cursor = conn.cursor()

        timestamp = datetime.now().strftime(
            "%d-%m-%Y %H:%M:%S"
        )

        cursor.execute("""
            INSERT INTO events
            (
                timestamp,
                source_ip,
                source_port,
                destination_port,
                protocol,
                service,
                event
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            source_ip,
            source_port,
            destination_port,
            protocol,
            service,
            event
        ))

        conn.commit()
        conn.close()

    def add_alert(
        self,
        source_ip,
        port,
        event,
        severity
    ):

        conn = self.connect()
        cursor = conn.cursor()

        timestamp = datetime.now().strftime(
            "%d-%m-%Y %H:%M:%S"
        )

        cursor.execute("""
            INSERT INTO alerts
            (
                timestamp,
                source_ip,
                port,
                event,
                severity,
                status
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            timestamp,
            source_ip,
            port,
            event,
            severity,
            "Detected"
        ))

        conn.commit()
        conn.close()

    def get_events(self):

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                id,
                timestamp,
                source_ip,
                source_port,
                destination_port,
                protocol,
                service,
                event
            FROM events
            ORDER BY id DESC
        """)

        data = cursor.fetchall()

        conn.close()

        return data


    def get_alerts(self):

        conn = self.connect()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                timestamp,
                source_ip,
                port,
                event,
                severity,
                status
            FROM alerts
            ORDER BY id DESC
        """)

        data = cursor.fetchall()

        conn.close()

        return data
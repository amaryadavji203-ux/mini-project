
from collections import defaultdict
from datetime import datetime


class IDS:

    def __init__(self):
        # Har source IP ke connections count honge
        self.connection_count = defaultdict(int)

        # Generated alerts yahan temporarily store honge
        self.alerts = []

    def analyze_connection(
        self,
        source_ip,
        source_port,
        destination_port,
        service,
        event
    ):

        # Source IP ka connection count increase karo
        self.connection_count[source_ip] += 1

        count = self.connection_count[source_ip]

        # Rule 1:
        # Same IP se 5 ya usse zyada connections
        if count >= 5:

            severity = "HIGH"

            alert_event = "Multiple Connection Attempts"

        # Rule 2:
        # SSH, FTP, Telnet jaise services
        elif destination_port in [21, 22, 23, 3389]:

            severity = "MEDIUM"

            alert_event = (
                f"Suspicious Service Connection - {service}"
            )

        # Normal connection
        else:

            severity = "LOW"

            alert_event = event

        # Result create karo
        result = {
            "timestamp": datetime.now().strftime(
                "%d-%m-%Y %H:%M:%S"
            ),
            "source_ip": source_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "service": service,
            "event": alert_event,
            "severity": severity
        }

        # Alert ko memory mein rakho
        self.alerts.append(result)

        return result
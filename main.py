import tkinter as tk
from tkinter import ttk, messagebox
from datetime import datetime
from honeypot import HoneyPot
from database import Database
from tkinter import filedialog
from report import generate_pdf_report
class HIDS:
    def __init__(self, root):
        self.root = root
        self.root.title("HHIDs -HYBRID Honeypot & Intrusion Detection System")
        self.root.geometry("1200x700")
        self.root.minsize(1000, 600)
         # Variables
        self.honeypot_running = False
        self.ids_running = False
        self.total_events = 0
        self.total_alerts = 0
        self.database=Database()
        self.honeypot = HoneyPot()

        # Theme
        self.bg = "#0b1220"
        self.sidebar = "#111827"
        self.card = "#172033"
        self.card2 = "#1d293d"
        self.text = "#e5e7eb"
        self.muted = "#94a3b8"
        self.green = "#22c55e"
        self.red = "#ef4444"
        self.yellow = "#f59e0b"
        self.blue = "#38bdf8"

        self.root.configure(bg=self.bg)

        self.setup_style()
        self.create_layout()

    # ---------------------------------------------------------
    # STYLE
    # ---------------------------------------------------------

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background=self.card2,
            foreground=self.text,
            fieldbackground=self.card2,
            rowheight=32,
            borderwidth=0,
            font=("Segoe UI", 10)
        )

        style.configure(
            "Treeview.Heading",
            background="#243149",
            foreground=self.text,
            font=("Segoe UI", 10, "bold"),
            padding=8
        )

        style.map(
            "Treeview",
            background=[("selected", "#2563eb")],
            foreground=[("selected", "white")]
        )

    # ---------------------------------------------------------
    # MAIN LAYOUT
    # ---------------------------------------------------------

    def create_layout(self):

        # Sidebar
        self.sidebar_frame = tk.Frame(
            self.root,
            bg=self.sidebar,
            width=230
        )
        self.sidebar_frame.pack(side="left", fill="y")
        self.sidebar_frame.pack_propagate(False)

        # Main area
        self.main_frame = tk.Frame(
            self.root,
            bg=self.bg
        )
        self.main_frame.pack(
            side="right",
            fill="both",
            expand=True
        )

        self.create_sidebar()
        self.create_dashboard()

    # ---------------------------------------------------------
    # SIDEBAR
    # ---------------------------------------------------------

    def create_sidebar(self):

        logo = tk.Label(
            self.sidebar_frame,
            text="🛡 HHIDS",
            bg=self.sidebar,
            fg=self.blue,
            font=("Segoe UI", 19, "bold")
        )
        logo.pack(pady=(30, 5))

        subtitle = tk.Label(
            self.sidebar_frame,
            text="Security Monitoring",
            bg=self.sidebar,
            fg=self.muted,
            font=("Segoe UI", 9)
        )
        subtitle.pack(pady=(0, 30))

        self.create_nav_button("▣   Dashboard", self.show_dashboard)
        self.create_nav_button("🍯  Honeypot", self.show_honeypot)
        self.create_nav_button("⚠   Alerts", self.show_alerts)
        self.create_nav_button("☷   Activity Logs", self.show_logs)
        self.create_nav_button("◈   Statistics", self.show_statistics)
        self.create_nav_button("▤  Reports", self.show_reports)

        # Bottom
        bottom = tk.Frame(
            self.sidebar_frame,
            bg=self.sidebar
        )
        bottom.pack(side="bottom", pady=25)

        tk.Label(
            bottom,
            text="HHIDS v1.0",
            bg=self.sidebar,
            fg=self.muted,
            font=("Segoe UI", 8)
        ).pack()

        tk.Label(
            bottom,
            text="RAJ KUMAR GOEL INSITUTE OF TECHNOLOGY",
            bg=self.sidebar,
            fg=self.muted,
            font=("Segoe UI", 8)
        ).pack()

        tk.Label(
          bottom,
          text="Mini Project ",
          bg=self.sidebar,
          fg=self.muted,
          font=("Segoe UI",8)
            ).pack()
    def create_nav_button(self, text, command):

        button = tk.Button(
            self.sidebar_frame,
            text=text,
            command=command,
            bg=self.sidebar,
            fg=self.text,
            activebackground="#1e293b",
            activeforeground=self.blue,
            relief="flat",
            bd=0,
            anchor="w",
            padx=25,
            pady=13,
            font=("Segoe UI", 11),
            cursor="hand2"
        )

        button.pack(fill="x", padx=10, pady=2)

    # ---------------------------------------------------------
    # CLEAR MAIN
    # ---------------------------------------------------------

    def clear_main(self):

        for widget in self.main_frame.winfo_children():
            widget.destroy()

    # ---------------------------------------------------------
    # DASHBOARD
    # ---------------------------------------------------------

    def create_dashboard(self):

        self.clear_main()

        # Header
        header = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        header.pack(fill="x", padx=30, pady=(25, 10))

        tk.Label(
            header,
            text="Security Dashboard",
            bg=self.bg,
            fg=self.text,
            font=("Segoe UI", 24, "bold")
        ).pack(side="left")

        self.time_label = tk.Label(
            header,
            text="",
            bg=self.bg,
            fg=self.muted,
            font=("Segoe UI", 10)
        )
        self.time_label.pack(side="right")

        self.update_time()

        # Status cards
        cards = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        cards.pack(fill="x", padx=30, pady=15)

        self.honey_status = self.create_stat_card(
            cards,
            "🍯 Honeypot",
            "ON"
            if self.honeypot_running else "OFF",
            self.green if self.honeypot_running else self.red
        )

        self.ids_status = self.create_stat_card(
            cards,
            "🛡 IDS",
            "ON"if self.ids_running else "OFF",
            self.green if self.ids_running else self.red
        )

        self.events_value = self.create_stat_card(
            cards,
            "▣ Total Events",
            "0",
            self.blue
        )

        self.alerts_value = self.create_stat_card(
            cards,
            "⚠ Total Alerts",
            "0",
            self.yellow
        )

        # Control panel
        control = tk.Frame(
            self.main_frame,
            bg=self.card,
            highlightthickness=1,
            highlightbackground="#26344a"
        )
        control.pack(
            fill="x",
            padx=30,
            pady=10
        )

        tk.Label(
            control,
            text="System Controls",
            bg=self.card,
            fg=self.text,
            font=("Segoe UI", 13, "bold")
        ).pack(side="left", padx=20, pady=15)

        tk.Button(
            control,
            text="▶ Start Honeypot",
            command=self.start_honeypot,
            bg="#166534",
            fg="white",
            relief="flat",
            padx=15,
            pady=8,
            cursor="hand2"
        ).pack(side="right", padx=10)

        tk.Button(
            control,
            text="⚡ Start IDS",
            command=self.start_ids,
            bg="#1d4ed8",
            fg="white",
            relief="flat",
            padx=15,
            pady=8,
            cursor="hand2"
        ).pack(side="right", padx=10)

        # Bottom section
        bottom = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        bottom.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=15
        )

        # Recent alerts
        alert_frame = tk.Frame(
            bottom,
            bg=self.card
        )
        alert_frame.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 10)
        )

        tk.Label(
            alert_frame,
            text="Recent Alerts",
            bg=self.card,
            fg=self.text,
            font=("Segoe UI", 13, "bold")
        ).pack(anchor="w", padx=20, pady=15)

        columns = (
            "time",
            "ip",
            "event",
            "severity"
        )

        self.alert_tree = ttk.Treeview(
            alert_frame,
            columns=columns,
            show="headings"
        )

        self.alert_tree.heading("time", text="Time")
        self.alert_tree.heading("ip", text="Source IP")
        self.alert_tree.heading("event", text="Event")
        self.alert_tree.heading("severity", text="Severity")

        self.alert_tree.column("time", width=80)
        self.alert_tree.column("ip", width=120)
        self.alert_tree.column("event", width=150)
        self.alert_tree.column("severity", width=90)

        self.alert_tree.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=(0, 15)
        )

        # Services
        service_frame = tk.Frame(
            bottom,
            bg=self.card,
            width=280
        )
        service_frame.pack(
            side="right",
            fill="y"
        )
        service_frame.pack_propagate(False)

        tk.Label(
            service_frame,
            text="Honeypot Services",
            bg=self.card,
            fg=self.text,
            font=("Segoe UI", 13, "bold")
        ).pack(anchor="w", padx=20, pady=15)

        self.service_row(service_frame, "SSH", "2222")
        self.service_row(service_frame, "HTTP", "8080")
        self.service_row(service_frame, "FTP", "2121")
        self.service_row(service_frame, "Telnet", "2323")
        self.update_dashboard_values()

    # ---------------------------------------------------------
    # STAT CARD
    # ---------------------------------------------------------

    def create_stat_card(self, parent, title, value, color):

        frame = tk.Frame(
            parent,
            bg=self.card,
            height=100
        )

        frame.pack(
            side="left",
            fill="x",
            expand=True,
            padx=5
        )

        tk.Label(
            frame,
            text=title,
            bg=self.card,
            fg=self.muted,
            font=("Segoe UI", 10)
        ).pack(anchor="w", padx=15, pady=(15, 3))

        value_label = tk.Label(
            frame,
            text=value,
            bg=self.card,
            fg=color,
            font=("Segoe UI", 22, "bold")
        )

        value_label.pack(
            anchor="w",
            padx=15,
            pady=(0, 10)
        )

        return value_label

    # ---------------------------------------------------------
    # SERVICE ROW
    # ---------------------------------------------------------

    def service_row(self, parent, service, port):

        row = tk.Frame(
            parent,
            bg=self.card2
        )
        row.pack(
            fill="x",
            padx=15,
            pady=5
        )

        tk.Label(
            row,
            text=service,
            bg=self.card2,
            fg=self.text,
            font=("Segoe UI", 10, "bold")
        ).pack(side="left", padx=10, pady=10)

        tk.Label(
            row,
            text=f"Port {port}",
            bg=self.card2,
            fg=self.muted,
            font=("Segoe UI", 9)
        ).pack(side="left")

        tk.Label(
            row,
            text="●",
            bg=self.card2,
            fg=self.red,
            font=("Segoe UI", 12)
        ).pack(side="right", padx=10)

    # ---------------------------------------------------------
    # HONEYPOT PAGE
    # ---------------------------------------------------------


    
    def show_honeypot(self):

        self.clear_main()

        self.page_title("Honeypot Management")

        container = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        container.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=20
        )

        services = [
            ("Fake SSH", "2222", "Simulated SSH service"),
            ("Fake HTTP", "8080", "Simulated HTTP service"),
            ("Fake FTP", "2121", "Simulated FTP service"),
            ("Fake Telnet", "2323", "Simulated Telnet service")
        ]

        for name, port, description in services:

            card = tk.Frame(
                container,
                bg=self.card
            )
            card.pack(fill="x", pady=8)

            tk.Label(
                card,
                text="🍯",
                bg=self.card,
                fg=self.yellow,
                font=("Segoe UI", 20)
            ).pack(side="left", padx=20)

            info = tk.Frame(
                card,
                bg=self.card
            )
            info.pack(side="left", pady=12)

            tk.Label(
                info,
                text=name,
                bg=self.card,
                fg=self.text,
                font=("Segoe UI", 12, "bold")
            ).pack(anchor="w")

            tk.Label(
                info,
                text=f"Port {port}  •  {description}",
                bg=self.card,
                fg=self.muted,
                font=("Segoe UI", 9)
            ).pack(anchor="w")

            status = "● ON" if self.honeypot_running else "● OFF"
            status_color = self.green if self.honeypot_running else self.red

            tk.Label(
                card,
                text=status,
                bg=self.card,
                fg=status_color,
                font=("Segoe UI", 10, "bold")
            ).pack(side="right", padx=25)

        button_frame = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        button_frame.pack(
            fill="x",
            padx=30,
            pady=20
        )

        tk.Button(
            button_frame,
            text="▶ START ALL HONEYPOTS",
            command=self.start_honeypot,
            bg="#166534",
            fg="white",
            relief="flat",
            padx=20,
            pady=12,
            cursor="hand2"
        ).pack(side="left")

        tk.Button(
            button_frame,
            text="■ STOP ALL",
            command=self.stop_honeypot,
            bg="#991b1b",
            fg="white",
            relief="flat",
            padx=20,
            pady=12,
            cursor="hand2"
        ).pack(side="left", padx=10)




    # ---------------------------------------------------------
    # ALERTS PAGE
    # ---------------------------------------------------------

    def show_alerts(self):

        self.clear_main()

        self.page_title("Security Alerts")

        frame = tk.Frame(
            self.main_frame,
            bg=self.card
        )
        frame.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=20
        )

        columns = (
            "time",
            "ip",
            "port",
            "event",
            "severity",
            "status"
        )

        tree = ttk.Treeview(
            frame,
            columns=columns,
            show="headings"
        )

        headings = {
            "time": "Timestamp",
            "ip": "Source IP",
            "port": "Port",
            "event": "Event",
            "severity": "Severity",
            "status": "Status"
        }

        for col, heading in headings.items():
            tree.heading(col, text=heading)

        tree.column("time", width=160)
        tree.column("ip", width=140)
        tree.column("port", width=80)
        tree.column("event", width=200)
        tree.column("severity", width=100)
        tree.column("status", width=100)

        tree.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=15
        )
        try:
            alerts = self.database.get_alerts()
            for row in alerts: tree.insert( "", "end", values=row )
        except Exception as e:
            print( "Alert loading error:", e )

    

        
    # ---------------------------------------------------------
    # LOGS PAGE
    # ---------------------------------------------------------


    def show_logs(self):

        self.clear_main()

        self.page_title("Activity Logs")

        # Search section
        search_frame = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        search_frame.pack(
            fill="x",
            padx=30,
            pady=10
        )

        tk.Label(
            search_frame,
            text="Search:",
            bg=self.bg,
            fg=self.text,
            font=("Segoe UI", 10)
        ).pack(side="left")

        search_entry = tk.Entry(
            search_frame,
            bg=self.card2,
            fg=self.text,
            insertbackground="white",
            relief="flat",
            width=35
        )

        search_entry.pack(
            side="left",
            padx=10,
            ipady=8
        )

        # Logs frame
        frame = tk.Frame(
            self.main_frame,
            bg=self.card
        )

        frame.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=10
        )

        columns = (
            "id",
            "time",
            "ip",
            "port",
            "protocol",
            "service",
            "event"
        )

        tree = ttk.Treeview(
            frame,
            columns=columns,
            show="headings"
        )

        headings = {
            "id": "ID",
            "time": "Timestamp",
            "ip": "Source IP",
            "port": "Port",
            "protocol": "Protocol",
            "service": "Service",
            "event": "Activity"
        }

        for col, heading in headings.items():
            tree.heading(col, text=heading)

        tree.column("id", width=50)
        tree.column("time", width=155)
        tree.column("ip", width=120)
        tree.column("port", width=70)
        tree.column("protocol", width=80)
        tree.column("service", width=100)
        tree.column("event", width=300)

        tree.pack(
            fill="both",
            expand=True,
            padx=15,
            pady=15
        )

        # Load events from database
        def load_logs(search_text=""):

            # Clear existing rows
            for item in tree.get_children():
                tree.delete(item)

            try:
                rows = self.database.get_events()

                # print("DATABASE ROWS:", rows)
                # if rows:
                #     print("FIRST ROW:", rows[0])
                #     print("COLUMN COUNT:", len(rows[0]))

                # Latest events first
                #rows = list(reversed(rows))
                row=self.database.get_events()

                for row in rows:

                    # Expected database format:
                    # id, timestamp, source_ip, source_port,
                    # destination_port, protocol, service, event

                    event_id = row[0]
                    timestamp = row[1]
                    source_ip = row[2]
                    destination_port = row[4]
                    protocol = row[5]
                    service = row[6]
                    event = row[7]

                    # Search filter
                    if search_text:
                        search_data = (
                            str(event_id) + " " +
                            str(timestamp) + " " +
                            str(source_ip) + " " +
                            str(destination_port) + " " +
                            str(protocol) + " " +
                            str(service) + " " +
                            str(event)
                        ).lower()

                        if search_text.lower() not in search_data:
                            continue

                    tree.insert(
                        "",
                        "end",
                        values=(
                            event_id,
                            timestamp,
                            source_ip,
                            destination_port,
                            protocol,
                            service,
                            event
                        )
                    )

            except Exception as e:
                messagebox.showerror(
                    "Database Error",
                    f"Unable to load logs:\n{e}"
                )

        # Search button
        tk.Button(
            search_frame,
            text="Search",
            command=lambda: load_logs(search_entry.get()),
            bg="#2563eb",
            fg="white",
            relief="flat",
            padx=15,
            pady=8
        ).pack(side="left")

        

        # Refresh button
        tk.Button(
            search_frame,
            text="↻ Refresh",
            command=lambda: load_logs(),
            bg="#16a34a",
            fg="white",
            relief="flat",
            padx=15,
            pady=8
        ).pack(side="left", padx=8)

        # Initial load
        load_logs()
    # ---------------------------------------------------------
    # STATISTICS PAGE
    # ---------------------------------------------------------#
    
    # ---------------------------------------------------------
    # STATISTICS PAGE
    # ---------------------------------------------------------

    def show_statistics(self):
        self.clear_main()
        self.page_title("Security Statistics")

        # Load data from database
        try:
            events = self.database.get_events()
            alerts = self.database.get_alerts()
        except Exception as e:
            messagebox.showerror(
                "Statistics Error",
                f"Unable to load statistics:\n{e}"
            )
            return

        # Count events by service
        service_counts = {
            "SSH": 0,
            "HTTP": 0,
            "FTP": 0,
            "TELNET": 0
        }

        for event in events:
            if len(event) > 6:
                service = str(event[6]).strip().upper()

                if service in service_counts:
                    service_counts[service] += 1

        # Count alerts by severity
        severity_counts = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0,
            "CRITICAL": 0
        }

        for alert in alerts:
            if len(alert) > 4:
                severity = str(alert[4]).strip().upper()

                if severity in severity_counts:
                    severity_counts[severity] += 1

        # Summary cards
        summary = tk.Frame(self.main_frame, bg=self.bg)
        summary.pack(fill="x", padx=30, pady=10)

        tk.Label(
            summary,
            text=f"Total Events: {len(events)}",
            bg=self.card,
            fg=self.blue,
            font=("Segoe UI", 14, "bold"),
            padx=20,
            pady=15
        ).pack(side="left", padx=(0, 10))

        tk.Label(
            summary,
            text=f"Total Alerts: {len(alerts)}",
            bg=self.card,
            fg=self.yellow,
            font=("Segoe UI", 14, "bold"),
            padx=20,
            pady=15
        ).pack(side="left")

        # Two statistics panels
        stats = tk.Frame(self.main_frame, bg=self.bg)
        stats.pack(
            fill="both",
            expand=True,
            padx=30,
            pady=20
        )

        # Events by service
        service_card = tk.Frame(stats, bg=self.card)
        service_card.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 10)
        )

        tk.Label(
            service_card,
            text="Events by Service",
            bg=self.card,
            fg=self.text,
            font=("Segoe UI", 14, "bold")
        ).pack(anchor="w", padx=20, pady=20)

        max_service = max(service_counts.values(), default=0)

        for name, count in service_counts.items():
            self.stat_bar(
                service_card,
                name,
                count,
                max_service,
                self.blue
            )

        # Alerts by severity
        severity_card = tk.Frame(stats, bg=self.card)
        severity_card.pack(
            side="right",
            fill="both",
            expand=True,
            padx=(10, 0)
        )

        tk.Label(
            severity_card,
            text="Alerts by Severity",
            bg=self.card,
            fg=self.text,
            font=("Segoe UI", 14, "bold")
        ).pack(anchor="w", padx=20, pady=20)

        severity_colors = {
            "LOW": self.blue,
            "MEDIUM": self.yellow,
            "HIGH": self.red,
            "CRITICAL": "#a855f7"
        }

        max_severity = max(severity_counts.values(), default=0)

        for name, count in severity_counts.items():
            self.stat_bar(
                severity_card,
                name,
                count,
                max_severity,
                severity_colors[name]
            )

        # Refresh button
        tk.Button(
            self.main_frame,
            text="Refresh Statistics",
            command=self.show_statistics,
            bg="#2563eb",
            fg="white",
            relief="flat",
            padx=15,
            pady=8
        ).pack(anchor="e", padx=30, pady=(0, 20))

    # ---------------------------------------------------------
    # STATISTICS BAR
    # ---------------------------------------------------------

    def stat_bar(self, parent, name, value, max_value, color):
        row = tk.Frame(parent, bg=self.card)
        row.pack(fill="x", padx=20, pady=12)

        tk.Label(
            row,
            text=name,
            bg=self.card,
            fg=self.text,
            width=10,
            anchor="w"
        ).pack(side="left")

        bar_bg = tk.Frame(
            row,
            bg="#26344a",
            height=18
        )
        bar_bg.pack(
            side="left",
            fill="x",
            expand=True,
            padx=5
        )
        bar_bg.pack_propagate(False)

        bar_width = 0
        if max_value > 0:
            bar_width = int((value / max_value) * 180)

        tk.Frame(
            bar_bg,
            bg=color,
            width=bar_width,
            height=18
        ).pack(side="left")

        tk.Label(
            row,
            text=str(value),
            bg=self.card,
            fg=self.text,
            width=5,
            anchor="e",
            font=("Segoe UI", 10, "bold")
        ).pack(side="right")



        # ---------------------------------------------------------
    # REPORTS PAGE
    # ---------------------------------------------------------

    def show_reports(self):
        self.clear_main()
        self.page_title("Security Reports")

        card = tk.Frame(self.main_frame, bg=self.card)
        card.pack(fill="x", padx=30, pady=20)

        tk.Label(
            card,
            text="PDF Security Report",
            bg=self.card,
            fg=self.text,
            font=("Segoe UI", 16, "bold")
        ).pack(anchor="w", padx=20, pady=(20, 8))

        tk.Label(
            card,
            text="Generate a PDF containing event logs, security alerts and summary.",
            bg=self.card,
            fg=self.muted,
            font=("Segoe UI", 10),
            wraplength=650,
            justify="left"
        ).pack(anchor="w", padx=20, pady=(0, 18))

        tk.Button(
            card,
            text="Generate PDF Report",
            command=self.generate_security_report,
            bg=self.blue,
            fg="#0b1220",
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            padx=18,
            pady=12,
            cursor="hand2"
        ).pack(anchor="w", padx=20, pady=(0, 20))

    # ---------------------------------------------------------
    # GENERATE PDF
    # ---------------------------------------------------------

    def generate_security_report(self):
        try:
            events = self.database.get_events()
            alerts = self.database.get_alerts()

            filename = (
                "HoneyShield_Report_"
                + datetime.now().strftime("%Y%m%d_%H%M%S")
                + ".pdf"
            )

            output_path = filedialog.asksaveasfilename(
                title="Save HoneyShield PDF Report",
                defaultextension=".pdf",
                initialfile=filename,
                filetypes=[("PDF files", "*.pdf")]
            )

            if not output_path:
                return

            generate_pdf_report(events, alerts, output_path)

            messagebox.showinfo(
                "Report Generated",
                "PDF report saved successfully!\n\n" + output_path
            )

        except Exception as e:
            messagebox.showerror(
                "Report Error",
                "Unable to generate PDF report:\n" + str(e)
            )


    # ---------------------------------------------------------
    # PAGE TITLE
    # ---------------------------------------------------------

    def page_title(self, title):

        header = tk.Frame(
            self.main_frame,
            bg=self.bg
        )
        header.pack(
            fill="x",
            padx=30,
            pady=(25, 10)
        )

        tk.Label(
            header,
            text=title,
            bg=self.bg,
            fg=self.text,
            font=("Segoe UI", 24, "bold")
        ).pack(anchor="w")

    # ---------------------------------------------------------
    # SYSTEM CONTROLS
    # ---------------------------------------------------------

    
    
    def start_honeypot(self):

        if self.honeypot_running:
            messagebox.showwarning(
                "Honeypot",
                "Honeypot is already running."
            )
            return

        try:
            self.honeypot.start_all()
            self.honeypot_running = True

            if hasattr(self, "honey_status"):
                self.honey_status.config(
                    text="ON",
                    fg=self.green
                )

            messagebox.showinfo(
                "Honeypot",
                "All honeypot services started successfully!"
            )

        except Exception as e:
            messagebox.showerror(
                "Honeypot Error",
                str(e)
            )
     
    def stop_honeypot(self):

        try:
            self.honeypot.stop_all()
        except Exception:
            pass

        self.honeypot_running = False

        if hasattr(self, "honey_status"):
            self.honey_status.config(
                text="OFF",
                fg=self.red
            )

        messagebox.showinfo(
            "Honeypot",
            "All honeypot services stopped."
        )

    def start_ids(self):

        self.ids_running = True

        if hasattr(self, "ids_status"):
            self.ids_status.config(
                text="ON",
                fg=self.green
            )

        messagebox.showinfo(
            "IDS",
            "Intrusion Detection System started!"
        )

    # ---------------------------------------------------------
    # DASHBOARD VALUES
    # ---------------------------------------------------------
    def update_dashboard_values(self):
        try:
        # =========================
        # TOTAL EVENTS
        # =========================
            events = self.database.get_events()
            self.total_events = len(events)

        # =========================
        # TOTAL ALERTS
        # =========================
            alerts = self.database.get_alerts()
            self.total_alerts = len(alerts)

        # =========================
        # UPDATE TOTAL EVENTS
        # =========================
            if hasattr(self, "events_value"):
                self.events_value.config(
                text=str(self.total_events)
            )

        # =========================
        # UPDATE TOTAL ALERTS
        # =========================
            if hasattr(self, "alerts_value"):
                self.alerts_value.config(
                text=str(self.total_alerts)
            )

        # =========================
        # UPDATE RECENT ALERTS
        # =========================
            if hasattr(self, "alert_tree"):

            # Remove old rows
                for item in self.alert_tree.get_children():
                    self.alert_tree.delete(item)

            # Latest 5 alerts
                for row in alerts[:5]:

                    self.alert_tree.insert(
                    "",
                    "end",
                    values=(
                        row[0],   # Timestamp
                        row[1],   # Source IP
                        row[3],   # Event
                        row[4]    # Severity
                    )
                )

        except Exception as e:
            print("Dashboard Error:", e)
    # ---------------------------------------------------------
    # TIME
    # ---------------------------------------------------------

    def update_time(self):

        if hasattr(self, "time_label")and self.time_label.winfo_exists():
            now = datetime.now().strftime(
                "%d-%m-%Y  %H:%M:%S"
            )

            self.time_label.config(
                text=now
            )

            self.root.after(
                1000,
                self.update_time
            )

    # ---------------------------------------------------------
    # PAGE METHODS
    # ---------------------------------------------------------

    def show_dashboard(self):
        self.create_dashboard()

if __name__ == "__main__":

    root = tk.Tk()

    app = HIDS(root)

    root.mainloop()
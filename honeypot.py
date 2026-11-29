import socket
import threading
from datetime import datetime
from database import Database
from ids import IDS


class HoneyPot:

    def __init__(self):

        self.running = False
        self.servers = []

        self.database = Database()
        self.ids=IDS()

        self.services = {
            2222: "SSH",
            8080: "HTTP",
            2121: "FTP",
            2323: "Telnet"
        }

    
        
    def log_event(self, ip, port, service, event, source_port=0):
        time = datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        print(
        f"[{time}] IP={ip} | "
        f"SOURCE_PORT={source_port} | "
        f"DESTINATION_PORT={port} | "
        f"SERVICE={service} | EVENT={event}"
    )
        self.database.add_event(
        source_ip=ip,
        source_port=source_port,
        destination_port=port,
        protocol="TCP",
        service=service,
        event=event
    )

        result = self.ids.analyze_connection(
        source_ip=ip,
        source_port=source_port,
        destination_port=port,
        service=service,
        event=event
    )
        print(
        f"[IDS] IP={result['source_ip']} | "
        f"SERVICE={result['service']} | "
        f"SEVERITY={result['severity']} | "
        f"EVENT={result['event']}"
    )
        if result["severity"] in ["HIGH", "MEDIUM", "CRITICAL"]:
            self.database.add_alert(
            source_ip=result["source_ip"],
            port=port,
            event=result["event"],
            severity=result["severity"]
        )


    def handle_client(self, client, address, port):

        # Client ka IP
        ip = address[0]

        # Client ka source port
        source_port = address[1]
        print("================================")
        print("NEW CONNECTION")
        print("Client IP:", ip)
        print("Client Port:", source_port)
        print("Full Address:", address)
        print("================================")


        service = self.services[port]

        print(
            f"[+] Connection from {ip}:{source_port}"
        )
        try:
            client.settimeout(5)


            self.log_event(
            ip,
            port,


            
            service,
            "Connection Attempt",
            source_port=source_port
        )

            
            if service == "HTTP":
                print(f"[DEBUG] HTTP request from {ip}:{source_port}")

                # Step 1: Client ki HTTP request read karo
                request = client.recv(4096)

                if request:
                    request_text = request.decode(
                        "utf-8", errors="replace"
                    )
                    print("[DEBUG] Request received:")
                    print(request_text.splitlines()[0])

                # Step 2: HTML page banao
                body = (
                    "<!DOCTYPE html>"
                    "<html>"
                    "<head>"
                    "<meta charset='UTF-8'>"
                    "<title>HoneyShield</title>"
                    "</head>"
                    "<body style='background:#ffffff;color:#111111;"
                    "font-family:Arial,sans-serif;padding:30px;'>"
                    "<h1>HoneyShield Server</h1>"
                    "<p>Welcome to the honeypot.</p>"
                    "</body>"
                    "</html>"
                )

                body_bytes = body.encode("utf-8")

                # Step 3: Proper HTTP headers banao
                headers = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body_bytes)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("ascii")

                # Step 4: Headers aur HTML bhejo
                client.sendall(headers + body_bytes)

                print(
                    f"[DEBUG] HTTP response sent: "
                    f"{len(body_bytes)} body bytes"
                )


        

        


            elif service == "SSH":

                client.sendall(
                    b"SSH-2.0-OpenSSH_8.2p1 Ubuntu\r\n"
                )

                try:

                    data = client.recv(1024)

                    if data:

                        self.log_event(
                            ip,
                            port,
                            service,
                            "SSH Data Received",
                            source_port=source_port
                            
                        )

                except socket.timeout:
                    pass

            elif service == "FTP":

                client.sendall(
                    b"220 HoneyShield FTP Server Ready\r\n"
                )

                try:

                    data = client.recv(1024)

                    if data:

                        self.log_event(
                            ip,
                            port,
                            service,
                            "FTP Command Received",
                            source_port=source_port
                        )

                except socket.timeout:
                    pass

            elif service == "Telnet":

                client.sendall(
                    b"Welcome to HoneyShield Telnet\r\n"
                    b"login: "
                )

                try:

                    data = client.recv(1024)

                    if data:

                        self.log_event(
                            ip,
                            port,
                            service,
                            "Telnet Login Attempt",
                            source_port=source_port
                        )

                except socket.timeout:
                    pass

        except Exception as e:
            import traceback
            traceback.print_exc()
            print(f"[ERROR] Client handler failed: {e}")
            

        finally:

            client.close()

    def start_service(self, port):

        server = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        server.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        try:

            # IMPORTANT:
            # 0.0.0.0 = all network interfaces
            server.bind(
                ("0.0.0.0", port)
            )

            server.listen(10)

            self.servers.append(server)

            print(
                f"[+] {self.services[port]} Honeypot "
                f"started on 0.0.0.0:{port}"
            )

            while self.running:

                try:

                    client, address = server.accept()

                    thread = threading.Thread(
                        target=self.handle_client,
                        args=(
                            client,
                            address,
                            port
                        ),
                        daemon=True
                    )

                    thread.start()

                except OSError:

                    break

        except Exception as e:

            print(
                f"[-] Could not start "
                f"{self.services[port]} on port {port}: {e}"
            )

    def start_all(self):

        if self.running:

            print(
                "[!] Honeypot already running."
            )

            return

        self.running = True

        print(
            "\n================================"
        )
        print(
            "      HONEYSHIELD HONEYPOT"
        )
        print(
            "================================"
        )

        for port in self.services:

            thread = threading.Thread(
                target=self.start_service,
                args=(port,),
                daemon=True
            )

            thread.start()

    def stop_all(self):

        self.running = False

        for server in self.servers:

            try:
                server.close()

            except:
                pass

        self.servers.clear()

        print(
            "[+] Honeypot stopped."
        )
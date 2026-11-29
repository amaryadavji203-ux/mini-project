
from datetime import datetime


def clean_text(value):
    """Convert database values to text supported by built-in PDF fonts."""
    text = str(value if value is not None else "-")
    return text.encode("ascii", "replace").decode("ascii")


def escape_pdf_text(value):
    """Escape special characters in PDF text strings."""
    text = clean_text(value)
    return (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def wrap_text(text, width=88):
    """Wrap long text so it fits on the PDF page."""
    words = clean_text(text).split()
    lines = []
    current = ""

    for word in words:
        if len(current) + len(word) + 1 > width:
            if current:
                lines.append(current)
            current = word
        else:
            current = (current + " " + word).strip()

    if current:
        lines.append(current)

    return lines or [""]


def generate_pdf_report(events, alerts, output_path):
    """
    Generate a PDF security report using Python built-in features only.

    Expected event tuple:
    id, timestamp, source_ip, source_port,
    destination_port, protocol, service, event

    Expected alert tuple:
    id, timestamp, source_ip, port, event, severity, status
    """

    generated_at = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    # ---------------------------------
    # Calculate summary statistics
    # ---------------------------------

    service_counts = {}
    for row in events:
        service = clean_text(row[6]).upper()
        service_counts[service] = service_counts.get(service, 0) + 1

    severity_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0,
        "CRITICAL": 0
    }

    for row in alerts:
        severity = clean_text(row[5]).upper()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    # Each line: (text, font_size, bold)
    lines = []

    def add(text="", size=9, bold=False):
        for part in wrap_text(text):
            lines.append((part, size, bold))

    # ---------------------------------
    # Report heading and summary
    # ---------------------------------

    add("HONEYSHIELD", 22, True)
    add("HONEYPOT & INTRUSION DETECTION SYSTEM", 12, True)
    add("SECURITY REPORT", 16, True)
    add("Generated: " + generated_at, 9)
    add("=" * 75, 9)

    add("1. EXECUTIVE SUMMARY", 13, True)
    add("Total Events: " + str(len(events)), 10, True)
    add("Total Alerts: " + str(len(alerts)), 10, True)

    add("")
    add("2. EVENTS BY SERVICE", 13, True)

    if service_counts:
        for service, count in sorted(service_counts.items()):
            add(f"{service}: {count}", 9)
    else:
        add("No events recorded.", 9)

    add("")
    add("3. ALERTS BY SEVERITY", 13, True)

    for severity, count in severity_counts.items():
        add(f"{severity}: {count}", 9)

    # Include any other severity labels found in the database.
    for severity, count in sorted(severity_counts.items()):
        pass

    known_severities = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    for row in alerts:
        severity = clean_text(row[5]).upper()
        if severity not in known_severities:
            add(f"{severity}: {severity_counts[severity]}", 9)
            known_severities.add(severity)

    # ---------------------------------
    # Full events section
    # ---------------------------------

    add("")
    add("4. ACTIVITY / EVENTS LOG", 13, True)
    add("-" * 75, 9)

    if not events:
        add("No event records found.", 9)

    for row in events:
        event_id = row[0] if len(row) > 0 else "-"
        timestamp = row[1] if len(row) > 1 else "-"
        source_ip = row[2] if len(row) > 2 else "-"
        source_port = row[3] if len(row) > 3 else "-"
        destination_port = row[4] if len(row) > 4 else "-"
        protocol = row[5] if len(row) > 5 else "-"
        service = row[6] if len(row) > 6 else "-"
        event = row[7] if len(row) > 7 else "-"

        add(f"Event ID: {event_id} | Time: {timestamp}", 9, True)
        add(f"Source IP: {source_ip} | Source Port: {source_port}", 9)
        add(
            f"Destination Port: {destination_port} | "
            f"Protocol: {protocol} | Service: {service}",
            9
        )
        add("Event: " + clean_text(event), 9)
        add("-" * 75, 9)

    # ---------------------------------
    # Full alerts section
    # ---------------------------------

    add("")
    add("5. SECURITY ALERTS", 13, True)
    add("-" * 75, 9)

    if not alerts:
        add("No security alerts recorded.", 9)

    for row in alerts:
        alert_id = row[0] if len(row) > 0 else "-"
        timestamp = row[1] if len(row) > 1 else "-"
        source_ip = row[2] if len(row) > 2 else "-"
        port = row[3] if len(row) > 3 else "-"
        event = row[4] if len(row) > 4 else "-"
        severity = row[5] if len(row) > 5 else "-"
        status = row[6] if len(row) > 6 else "-"

        add(f"Alert ID: {alert_id} | Time: {timestamp}", 9, True)
        add(f"Source IP: {source_ip} | Port: {port}", 9)
        add(f"Severity: {severity} | Status: {status}", 9, True)
        add("Event: " + clean_text(event), 9)
        add("-" * 75, 9)

    add("")
    add("End of HoneyShield Security Report", 10, True)

    # ---------------------------------
    # Split content into A4 pages
    # ---------------------------------

    pages = []
    page_lines = []
    y = 790

    for text, size, bold in lines:
        line_height = size + 6

        if y - line_height < 55:
            pages.append(page_lines)
            page_lines = []
            y = 790

        page_lines.append((text, size, bold, y))
        y -= line_height

    if page_lines or not pages:
        pages.append(page_lines)

    # ---------------------------------
    # Build a basic PDF file
    # using PDF objects directly
    # ---------------------------------

    objects = [None]

    def add_object(content):
        objects.append(content)
        return len(objects) - 1

    catalog_id = add_object("")
    pages_id = add_object("")

    regular_font_id = add_object(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    )
    bold_font_id = add_object(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
    )

    page_ids = []

    for page_number, page in enumerate(pages, start=1):
        commands = []

        # Report content
        for text, size, bold, y_pos in page:
            font = "F2" if bold else "F1"
            escaped = escape_pdf_text(text)

            commands.append(
                f"BT /{font} {size} Tf 48 {y_pos} Td "
                f"({escaped}) Tj ET"
            )

        # Footer
        commands.append(
            f"BT /F1 8 Tf 48 30 Td "
            f"(HoneyShield Report | Page {page_number}) Tj ET"
        )

        stream = "\n".join(commands).encode("ascii")

        content_id = add_object(
            f"<< /Length {len(stream)} >>\n"
            f"stream\n{stream.decode('ascii')}\nendstream"
        )

        page_id = add_object(
            f"<< /Type /Page /Parent {pages_id} 0 R "
            f"/MediaBox [0 0 595 842] "
            f"/Resources << /Font << "
            f"/F1 {regular_font_id} 0 R "
            f"/F2 {bold_font_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        )

        page_ids.append(page_id)

    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)

    objects[catalog_id] = (
        f"<< /Type /Catalog /Pages {pages_id} 0 R >>"
    )

    objects[pages_id] = (
        f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>"
    )

    # Write PDF objects and cross-reference table.
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]

    for object_id in range(1, len(objects)):
        offsets.append(len(pdf))

        body = objects[object_id].encode("ascii")
        pdf.extend(f"{object_id} 0 obj\n".encode("ascii"))
        pdf.extend(body)
        pdf.extend(b"\nendobj\n")

    xref_offset = len(pdf)

    pdf.extend(f"xref\n0 {len(objects)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")

    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    pdf.extend(
        (
            f"trailer\n<< /Size {len(objects)} "
            f"/Root {catalog_id} 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )

    with open(output_path, "wb") as pdf_file:
        pdf_file.write(pdf)

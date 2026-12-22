from html import escape

from PySide6.QtWidgets import QTextEdit, QWidget

from style import C, set_mark
from widgets import Table, label, layout, line, local, panel, stamp


def state(row, key):
    return row["checks"][key]["state"] if row["checks"] else "unknown"


def summary(row, key, configuration=None):
    if not row["checks"]:
        return "—"
    value = state(row, key)
    if configuration and value != "active" and state(row, configuration) == "configured":
        return "Configured"
    if key.startswith("smb_"):
        return {"configured": "Required", "disabled": "Optional"}.get(value, "Unknown")
    return value.title()


def last_assessment(row):
    if not row["assessed_at"]:
        return "Awaiting report"
    if row["stale"] or row["status"] == "offline":
        return "Stale · " + local(row["assessed_at"]).strftime("%H:%M:%S")
    return stamp(row["assessed_at"])


COLUMNS = [
    ("Endpoint", 0, "hostname"),
    ("LSA", 111, lambda r: summary(r, "lsa_protection", "lsa_configuration")),
    ("Credential Guard", 133, lambda r: summary(r, "credential_guard", "credential_guard_configuration")),
    ("SMB client", 105, lambda r: summary(r, "smb_client_signing")),
    ("SMB server", 105, lambda r: summary(r, "smb_server_signing")),
    ("Sysmon", 100, lambda r: summary(r, "sysmon")),
    ("Last assessment", 150, last_assessment),
]


def recommendations(row):
    if row["stale"] or row["status"] == "offline":
        yield "Check the agent connection. These results describe the last report."
    if not row["checks"]:
        yield "Start the Phase 05 agent and wait for the first assessment."
        return
    lsa = state(row, "lsa_protection")
    if lsa != "active":
        if state(row, "lsa_configuration") == "disabled":
            yield "Review the disabled RunAsPPL setting and check compatibility before enabling LSA protection."
        yield "Verify System log access and look for a WinInit 12 record from this boot."
    elif state(row, "lsa_configuration") == "disabled":
        yield "LSA protection is active despite RunAsPPL being zero. Review policy and firmware settings."
    guard = state(row, "credential_guard")
    if guard == "unknown":
        yield "Check access to the local Win32_DeviceGuard provider."
    elif guard == "disabled":
        if state(row, "credential_guard_configuration") == "configured":
            yield "Credential Guard is configured but not running. Check virtualization support and boot diagnostics."
        else:
            yield "Review Credential Guard support and policy for this endpoint."
    for role in ("client", "server"):
        signing = state(row, f"smb_{role}_signing")
        if signing == "disabled":
            yield f"Review SMB {role} compatibility before requiring signing."
        elif signing == "unknown":
            yield f"Verify the SMB {role} signing requirement locally."
    if state(row, "sysmon") != "active":
        yield "Check the Sysmon service, Operational channel and agent permissions."


def details_html(row):
    advice = list(recommendations(row))
    html = f'<b style="color:{C["text"]}">Recommendations</b>'
    if advice:
        html += "<ul>" + "".join(f"<li>{escape(text)}</li>" for text in advice) + "</ul>"
    else:
        html += "<p>No changes suggested by these checks.</p>"
    if not row["checks"]:
        return html

    html += '<p><b>Supporting evidence</b></p><table width="100%" cellpadding="5">'
    for key, name in (
        ("lsa_configuration", "LSA configuration"),
        ("lsa_protection", "LSA runtime"),
        ("credential_guard_configuration", "Credential Guard config"),
        ("credential_guard", "Credential Guard runtime"),
        ("smb_client_signing", "SMB client signing"),
        ("smb_server_signing", "SMB server signing"),
        ("sysmon", "Sysmon"),
    ):
        status = summary(row, key)
        color = {"Active": "green", "Configured": "blue", "Disabled": "amber",
                 "Optional": "amber", "Required": "green"}.get(status, "muted")
        evidence = escape(row["checks"][key]["evidence"])
        html += (f'<tr><td width="180">{name}</td><td width="94" style="color:{C[color]}">'
                 f'{status}</td><td style="color:{C["muted"]}">{evidence}</td></tr>')
    return html + "</table>"


class Protection(QWidget):
    def __init__(self):
        super().__init__()
        self.selected = None
        outer = layout(self, gap=14)
        self.fleet = panel()
        self.fleet.setMaximumHeight(253)
        self.fleet.setMinimumHeight(116)
        outer.addWidget(self.fleet, 2)
        box = layout(self.fleet, margins=(1, 6, 1, 6), gap=0)
        self.table = Table(COLUMNS, self.select, "protection", badges=[c[0] for c in COLUMNS[1:-1]], min_flex=126)
        box.addWidget(self.table)
        self.table.view.selectionModel().currentRowChanged.connect(self.row_changed)
        self.detail = panel()
        outer.addWidget(self.detail, 3)
        box = layout(self.detail, margins=(18, 14, 18, 14), gap=12)
        header = layout(None, True, gap=9)
        self.mark = label()
        header.addWidget(self.mark)
        self.host = label("", "section")
        self.when = label("", "small")
        header.addWidget(self.host, 1)
        header.addWidget(self.when)
        box.addLayout(header)
        box.addWidget(line())
        self.text = QTextEdit()
        self.text.setObjectName("protectionDetails")
        self.text.setReadOnly(True)
        box.addWidget(self.text)
        self.detail.hide()
        outer.addStretch(0)

    def refresh_icons(self):
        set_mark(self.mark, "endpoints", size=17)
        if self.selected:
            self.text.setHtml(details_html(self.selected))

    def display(self, rows):
        if not rows:
            self.fleet.setMaximumHeight(253)
            self.selected = None
            self.detail.hide()
            self.text.clear()
            self.table.show_rows([], "No endpoints registered", "Start an agent to receive protection assessments.")
            return
        if self.table.model.items == rows:
            return
        hostname = self.selected["hostname"] if self.selected else None
        index = next((i for i, row in enumerate(rows) if row["hostname"] == hostname), 0)
        height = self.table.view.verticalHeader().defaultSectionSize()
        self.fleet.setMaximumHeight(max(116, min(253, 64 + len(rows) * height)))
        self.table.show_rows(rows, "", "")
        self.detail.show()
        self.table.view.selectRow(index)
        self.select(rows[index])

    def row_changed(self, current, previous):
        if current.isValid():
            self.select(self.table.model.items[current.row()])

    def select(self, row):
        if self.selected == row:
            return
        scroll = self.text.verticalScrollBar()
        position = scroll.value() if self.selected and row["hostname"] == self.selected["hostname"] else 0
        self.selected = row
        self.host.setText(row["hostname"])
        when = ("Assessed " + local(row["assessed_at"]).strftime("%d %b %Y  %H:%M:%S")
                if row["assessed_at"] else "No assessment received")
        status = row["status"].title()
        if row["stale"]:
            status += "  ·  Stale"
        self.when.setText(f"{status}   ·   {when}")
        self.text.setHtml(details_html(row))
        scroll.setValue(position)

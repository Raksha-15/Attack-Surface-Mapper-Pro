from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QLabel,
    QPushButton,
    QLineEdit,
    QTextEdit,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QMessageBox,
    QProgressBar,
    QFrame
)
from PySide6.QtCore import Qt, QObject, Signal, QThread
from scanner import AttackSurfaceScanner

class ScanWorker(QObject):
    """
    Worker object that executes the attack surface scan in a background thread.
    This prevents the main UI thread from freezing during network activities.
    """
    finished = Signal(dict)
    error = Signal(str)

    def __init__(self, target):
        super().__init__()
        self.target = target

    def run(self):
        try:
            scanner = AttackSurfaceScanner(self.target)
            results = scanner.run_scan()
            self.finished.emit(results)
        except Exception as e:
            self.error.emit(str(e))

class AttackSurfaceMapper(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Attack Surface Mapper Pro")
        self.resize(1100, 700)
        
        # Keep track of active thread components
        self.scan_thread = None
        self.worker = None

        self.init_ui()

    def init_ui(self):
        # Central widget configuration
        central = QWidget()
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(20, 20, 20, 20)
        root.setSpacing(15)

        # Header Title Banner
        title = QLabel("Attack Surface Mapper Pro")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("QLabel { font-size: 28px; font-weight: bold; }")
        root.addWidget(title)

        # Target Entry Row
        top = QHBoxLayout()
        self.target = QLineEdit()
        self.target.setPlaceholderText("example.com")
        self.scan_btn = QPushButton("Start Scan")
        self.scan_btn.clicked.connect(self.start_scan)
        top.addWidget(self.target)
        top.addWidget(self.scan_btn)
        root.addLayout(top)

        # Dynamic/Loading Progress Bar
        self.progress = QProgressBar()
        self.progress.setValue(0)
        root.addWidget(self.progress)

        # Metric Metrics Grid (Cards)
        cards = QGridLayout()
        root.addLayout(cards)

        self.lbl_target = QLabel("Target\n-")
        self.lbl_ip = QLabel("IP\n-")
        self.lbl_ports = QLabel("Ports\n0")
        self.lbl_risk = QLabel("Risk\n0")

        for lbl in [self.lbl_target, self.lbl_ip, self.lbl_ports, self.lbl_risk]:
            lbl.setFrameShape(QFrame.Box)
            lbl.setAlignment(Qt.AlignCenter)
            lbl.setMinimumHeight(70)
            lbl.setStyleSheet("QLabel { font-size: 14px; }")

        cards.addWidget(self.lbl_target, 0, 0)
        cards.addWidget(self.lbl_ip, 0, 1)
        cards.addWidget(self.lbl_ports, 1, 0)
        cards.addWidget(self.lbl_risk, 1, 1)

        # Main Output Log Box
        self.output = QTextEdit()
        self.output.setReadOnly(True)
        root.addWidget(self.output)

        # Bottom Bar Actions
        bottom = QHBoxLayout()
        bottom.addStretch()
        self.export_btn = QPushButton("Export PDF")
        self.export_btn.setEnabled(False)
        bottom.addWidget(self.export_btn)
        root.addLayout(bottom)

    def start_scan(self):
        target = self.target.text().strip()
        if not target:
            QMessageBox.warning(self, "Target Error", "Please enter a domain.")
            return

        # Prepare UI for scan initialization
        self.scan_btn.setEnabled(False)
        self.progress.setValue(10)
        
        # Setting min/max to 0 creates an infinite busy animation safely
        self.progress.setMinimum(0)
        self.progress.setMaximum(0)
        
        self.output.clear()
        self.output.append("Initializing Background Mapping Engine...\n")

        # Spawn clean thread infrastructure to avoid UI locking crashes
        self.scan_thread = QThread()
        self.worker = ScanWorker(target)
        self.worker.moveToThread(self.scan_thread)

        # Bind lifecycle events securely
        self.scan_thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.handle_success)
        self.worker.error.connect(self.handle_error)
        
        # Clean up thread memory safely when execution stops
        self.worker.finished.connect(self.scan_thread.quit)
        self.worker.error.connect(self.scan_thread.quit)
        self.worker.finished.connect(self.worker.deleteLater)
        self.worker.error.connect(self.worker.deleteLater)
        self.scan_thread.finished.connect(self.scan_thread.deleteLater)

        self.scan_thread.start()

    def handle_success(self, results):
        self.progress.setMaximum(100)
        self.progress.setValue(100)
        self.scan_btn.setEnabled(True)
        self.show_results(results)

    def handle_error(self, error_msg):
        self.progress.setMaximum(100)
        self.progress.setValue(0)
        self.scan_btn.setEnabled(True)
        self.output.append(f"\nCRITICAL ERROR ENCOUNTERED:\n{error_msg}")

    def show_results(self, r):
        # Update upper status metrics panel
        self.lbl_target.setText(f"Target\n{r['target']}")
        self.lbl_ip.setText(f"IP\n{r['ip'] if r['ip'] else 'N/A'}")
        self.lbl_ports.setText(f"Ports\n{len(r['ports'])}")
        self.lbl_risk.setText(f"Risk\n{r['risk_score']}")

        self.output.clear()

        # 1. WHOIS Context Block
        self.output.append("=" * 60)
        self.output.append("WHOIS SUMMARY")
        self.output.append("=" * 60)
        for k, v in r["whois"].items():
            self.output.append(f"{k.capitalize()}: {v}")
        self.output.append("")

        # 2. DNS Zone Context Block
        self.output.append("=" * 60)
        self.output.append("DNS RECORDS")
        self.output.append("=" * 60)
        for record, values in r["dns"].items():
            self.output.append(f"\n{record}:")
            if values:
                for value in values:
                    self.output.append(f"  • {value}")
            else:
                self.output.append("  No record discovered.")
        self.output.append("")

        # 3. Subdomains Map Data
        self.output.append("=" * 60)
        self.output.append(f"DISCOVERED SUBDOMAINS ({len(r['subdomains'])})")
        self.output.append("=" * 60)
        if r["subdomains"]:
            for sub in r["subdomains"]:
                self.output.append(f" • {sub}")
        else:
            self.output.append("No active subdomains resolved via certificate maps.")
        self.output.append("")

        # 4. Core Network Open Ports Status
        self.output.append("=" * 60)
        self.output.append("OPEN PORTS MAPPED")
        self.output.append("=" * 60)
        if r["ports"]:
            for port in r["ports"]:
                self.output.append(f"Port Detected Exposed -> [{port}]")
        else:
            self.output.append("No critical open listening ports discovered on profile footprint.")
        self.output.append("")

        # 5. Security Header Assessment Profile
        self.output.append("=" * 60)
        self.output.append("HTTP SECURITY HEADERS")
        self.output.append("=" * 60)
        for header, value in r["headers"].items():
            self.output.append(f"{header}: {value}")
        self.output.append("")

        # 6. SSL Validation Layer Info
        self.output.append("=" * 60)
        self.output.append("SSL/TLS CERTIFICATE ATTRIBUTES")
        self.output.append("=" * 60)
        for key, value in r["ssl"].items():
            self.output.append(f"{key}: {value}")
        self.output.append("")

        # 7. Core Structural Finding Engines Log Summary
        self.output.append("=" * 60)
        self.output.append("RECONNAISSANCE FINDINGS")
        self.output.append("=" * 60)
        if r["findings"]:
            for finding in r["findings"]:
                self.output.append(f"🚨 {finding}")
        else:
            self.output.append("No direct tactical vulnerabilities or misconfigurations parsed.")

        # Unlock PDF Report Export Engine triggers
        self.export_btn.setEnabled(True)
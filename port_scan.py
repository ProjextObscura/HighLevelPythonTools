import sys
import socket
import threading
from PyQt6.QtCore import pyqtSignal, QObject
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QLineEdit, QPushButton, QTextEdit, QLabel, QProgressBar)

class ScannerWorker(QObject):
    result_signal = pyqtSignal(str)
    progress_signal = pyqtSignal(int)
    finished_signal = pyqtSignal()
    
    def scan_port(self, host, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                self.result_signal.emit(f"Port {port}: OPEN")
            return result
        except socket.error:
            # This can happen if the host is down or the port is filtered.
            # We don't need to report every closed/unreachable port.
            pass
    
    def scan_range(self, host, start_port, end_port):
        try:
            target_ip = socket.gethostbyname(host)
            total_ports = end_port - start_port + 1
            if total_ports <= 0:
                self.finished_signal.emit()
                return

            self.result_signal.emit(f"Scanning {host} ({target_ip})...\n")
            for i, port in enumerate(range(start_port, end_port + 1)):
                self.scan_port(target_ip, port)
                progress = int(((i + 1) / total_ports) * 100)
                self.progress_signal.emit(progress)
        except socket.gaierror:
            self.result_signal.emit(f"Error: Hostname '{host}' could not be resolved.")
        finally:
            self.finished_signal.emit()

class PortScannerApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        self.setWindowTitle("NSA PORT SCANNER | TACTICAL NETWORK RECONNAISSANCE")
        self.setGeometry(100, 100, 800, 700)
        self.setStyleSheet(self.get_dark_theme())
        
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout()
        
        # Add NSA banner
        banner = QLabel("╔══════════════════════════════════════════════════════╗")
        banner.setFont(QFont("Courier", 10, QFont.Weight.Bold))
        banner.setStyleSheet("color: #00FF00;")
        layout.addWidget(banner)
        
        title = QLabel("║     NSA TACTICAL PORT SCANNER v1.0              ║")
        title.setFont(QFont("Courier", 11, QFont.Weight.Bold))
        title.setStyleSheet("color: #00FF00;")
        layout.addWidget(title)
        
        subtitle = QLabel("║  Network Reconnaissance & Vulnerability Tool   ║")
        subtitle.setFont(QFont("Courier", 9))
        subtitle.setStyleSheet("color: #00AA00;")
        layout.addWidget(subtitle)
        
        footer = QLabel("╚══════════════════════════════════════════════════════╝")
        footer.setFont(QFont("Courier", 10, QFont.Weight.Bold))
        footer.setStyleSheet("color: #00FF00;")
        layout.addWidget(footer)
        
        layout.addSpacing(15)
        
        host_label = QLabel("Target Host or IP:")
        host_label.setStyleSheet("color: #00FF00; font-weight: bold;")
        layout.addWidget(host_label)
        self.ip_input = QLineEdit()
        layout.addWidget(self.ip_input)
        
        port_layout = QHBoxLayout()
        start_label = QLabel("Start Port:")
        start_label.setStyleSheet("color: #00FF00;")
        port_layout.addWidget(start_label)
        self.start_port = QLineEdit("1")
        port_layout.addWidget(self.start_port)
        end_label = QLabel("End Port:")
        end_label.setStyleSheet("color: #00FF00;")
        port_layout.addWidget(end_label)
        self.end_port = QLineEdit("1024")
        port_layout.addWidget(self.end_port)
        layout.addLayout(port_layout)
        
        self.scan_button = QPushButton("▶ INITIATE SCAN")
        self.scan_button.setFont(QFont("Arial", 10, QFont.Weight.Bold))
        self.scan_button.setStyleSheet("""QPushButton {
            background-color: #00AA00;
            color: #000000;
            border: 2px solid #00FF00;
            padding: 8px;
            font-weight: bold;
        }
        QPushButton:hover {
            background-color: #00FF00;
        }
        QPushButton:pressed {
            background-color: #008800;
        }""")
        self.scan_button.clicked.connect(self.start_scan)
        layout.addWidget(self.scan_button)
        
        progress_label = QLabel("Scan Progress:")
        progress_label.setStyleSheet("color: #00FF00; font-weight: bold;")
        layout.addWidget(progress_label)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setStyleSheet("""QProgressBar {
            border: 2px solid #00FF00;
            border-radius: 3px;
            text-align: center;
            color: #00FF00;
        }
        QProgressBar::chunk {
            background-color: #00AA00;
        }""")
        layout.addWidget(self.progress_bar)
        
        results_label = QLabel("Scan Results:")
        results_label.setStyleSheet("color: #00FF00; font-weight: bold;")
        layout.addWidget(results_label)
        
        self.results = QTextEdit()
        self.results.setReadOnly(True)
        self.results.setStyleSheet("""QTextEdit {
            background-color: #0a0a0a;
            color: #00FF00;
            border: 2px solid #00AA00;
            font-family: Courier;
            font-size: 9pt;
        }""")
        layout.addWidget(self.results)
        
        central_widget.setLayout(layout)
        self.worker = ScannerWorker()
        self.worker.progress_signal.connect(self.update_progress)
        self.worker.result_signal.connect(self.display_result)
        self.worker.finished_signal.connect(self.scan_finished)
    
    def start_scan(self):
        host = self.ip_input.text()
        if not host:
            self.results.setText("Please enter a target host or IP.")
            return

        try:
            start = int(self.start_port.text())
            end = int(self.end_port.text())
            self.results.clear()
            self.progress_bar.setValue(0)
            self.scan_button.setEnabled(False)
            thread = threading.Thread(target=self.worker.scan_range, args=(host, start, end))
            thread.daemon = True
            thread.start()
        except ValueError:
            self.results.setText("Invalid port range")
            self.scan_button.setEnabled(True)

    def update_progress(self, value):
        self.progress_bar.setValue(value)
    
    def display_result(self, message):
        self.results.append(message)

    def scan_finished(self):
        self.results.append("\n[*] Scan finished.")
        self.scan_button.setEnabled(True)
    
    def get_dark_theme(self):
        return """QMainWindow {
            background-color: #0a0a0a;
        }
        QLabel {
            color: #00FF00;
        }
        QLineEdit {
            background-color: #1a1a1a;
            color: #00FF00;
            border: 1px solid #00AA00;
            padding: 5px;
            font-family: Courier;
        }
        QLineEdit:focus {
            border: 2px solid #00FF00;
        }
        """

if __name__ == "__main__":
    app = QApplication(sys.argv)
    scanner = PortScannerApp()
    scanner.show()
    sys.exit(app.exec())
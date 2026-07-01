import sys
from PySide6.QtWidgets import QApplication
from gui import AttackSurfaceMapper

app = QApplication(sys.argv)

window = AttackSurfaceMapper()
window.show()

sys.exit(app.exec())
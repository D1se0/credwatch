"""Dev tool: render every page (native Qt plugin, no visible desktop needed) and save PNGs.
Usage: ui_snapshot.py OUTDIR [--run] [--demo] [--size 1440x900]   (--demo = fictitious data, safe for README / website screenshots)"""
import os, sys
os.environ.setdefault("QT_QPA_PLATFORM", os.environ.get("CW_QPA", "windows"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtWidgets import QApplication
from interface.dashboard import NAV, MainWindow
from interface.state import AppState
from interface.styles import apply_theme

out = sys.argv[1]; os.makedirs(out, exist_ok=True)
size = next((a.split("=")[-1] if "=" in a else sys.argv[i + 1] for i, a in enumerate(sys.argv) if a.startswith("--size")), "1440x900")
W, H = (int(x) for x in size.lower().split("x"))
app = QApplication([]); apply_theme(app)
state = AppState()
if "--demo" in sys.argv:
    state.load_demo()
w = MainWindow(state); w.resize(W, H); w.show()
def pump(ms=300):
    l = QEventLoop(); QTimer.singleShot(ms, l.quit); l.exec()
if "--run" in sys.argv and not state.demo:
    state.start()
    while state.running:
        pump(200)
    pump(500)
pump(600)
for i, (name, _) in enumerate(NAV):
    w.go(i); pump(350)
    w.grab().save(os.path.join(out, f"{i:02d}-{name.lower().replace(' ', '-')}.png"))
w.close()
print("saved", len(NAV), "snapshots to", out)

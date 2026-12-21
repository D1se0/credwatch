# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec: single-file, windowed (no console), custom icon + version resource.
import os
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))

# engine.load_registry() imports modules by name at runtime, so PyInstaller cannot see them: declare them explicitly.
hidden = collect_submodules("modules") + collect_submodules("core") + collect_submodules("interface")

# Qt subsystems CREDWATCH never uses (keeps the executable much smaller).
EXCLUDES = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebEngineQuick", "PySide6.QtWebChannel", "PySide6.QtWebSockets",
    "PySide6.QtQuick", "PySide6.QtQuick3D", "PySide6.QtQuickWidgets", "PySide6.QtQml", "PySide6.QtQmlCore", "PySide6.Qt3DCore", "PySide6.Qt3DRender",
    "PySide6.Qt3DInput", "PySide6.Qt3DLogic", "PySide6.Qt3DAnimation", "PySide6.Qt3DExtras", "PySide6.QtMultimedia", "PySide6.QtMultimediaWidgets",
    "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtGraphs", "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtSql", "PySide6.QtTest",
    "PySide6.QtSensors", "PySide6.QtBluetooth", "PySide6.QtNfc", "PySide6.QtPositioning", "PySide6.QtLocation", "PySide6.QtRemoteObjects",
    "PySide6.QtScxml", "PySide6.QtSerialPort", "PySide6.QtSerialBus", "PySide6.QtStateMachine", "PySide6.QtTextToSpeech", "PySide6.QtHttpServer",
    "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtUiTools", "PySide6.QtOpenGL", "PySide6.QtOpenGLWidgets", "PySide6.QtSpatialAudio",
    "tkinter", "pytest", "_pytest", "pip", "setuptools", "pydoc_data", "unittest",
]

a = Analysis(
    [os.path.join(ROOT, "main.py")], pathex=[ROOT],
    datas=[(os.path.join(ROOT, "assets", "credwatch.ico"), "assets"), (os.path.join(ROOT, "modules", "ad_collector.ps1"), "modules")],
    hiddenimports=hidden, excludes=EXCLUDES, noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="CREDWATCH", console=False, disable_windowed_traceback=False,
    icon=os.path.join(ROOT, "assets", "credwatch.ico"), version=os.path.join(ROOT, "build", "version_info.txt"),
    upx=False, strip=False, uac_admin=False, runtime_tmpdir=None,
)


# ---- console edition: no Qt, no GUI package -> small, blocks the calling shell, real exit codes, pipeable stdout ----
hidden_cli = collect_submodules("modules") + collect_submodules("core")
a2 = Analysis(
    [os.path.join(ROOT, "main.py")], pathex=[ROOT], datas=[(os.path.join(ROOT, "modules", "ad_collector.ps1"), "modules")], hiddenimports=hidden_cli,
    excludes=["PySide6", "shiboken6", "interface", "tkinter", "pytest", "_pytest", "pip", "setuptools", "pydoc_data", "unittest"], noarchive=False,
)
pyz2 = PYZ(a2.pure)
exe2 = EXE(
    pyz2, a2.scripts, a2.binaries, a2.datas, [],
    name="CREDWATCH-cli", console=True,
    icon=os.path.join(ROOT, "assets", "credwatch.ico"), version=os.path.join(ROOT, "build", "version_info_cli.txt"),
    upx=False, strip=False, uac_admin=False, runtime_tmpdir=None,
)

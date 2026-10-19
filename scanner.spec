# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files, collect_all

falconpy_datas, falconpy_binaries, falconpy_hiddenimports = collect_all('falconpy')
rich_datas, rich_binaries, rich_hiddenimports = collect_all('rich')

a = Analysis(
    ['scanner.py'],
    pathex=[],
    binaries=falconpy_binaries + rich_binaries,
    datas=falconpy_datas + rich_datas,
    hiddenimports=falconpy_hiddenimports + rich_hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='falcon-scanner',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

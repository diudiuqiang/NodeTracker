# -*- mode: python ; coding: utf-8 -*-

import os

# v1.9.2：v2rayN 安装路径会变，sing-box 内核按需打包（存在才打，避免打包失败）
_KERNEL_CANDIDATES = [
    r"C:\v2rayN-windows-64\bin\sing_box\sing-box.exe",
    r"C:\v2rayN-With-Core\bin\sing_box\sing-box.exe",
]
_binaries = []
for _kc in _KERNEL_CANDIDATES:
    if os.path.exists(_kc):
        _binaries.append((_kc, '.'))
        break

a = Analysis(
    ['node_stability_tracker.py'],
    pathex=[],
    binaries=_binaries,
    datas=[('app_icon.ico', '.')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

# v1.9.20：onefile → onedir
#   onefile 每次启动解压到 %TEMP%\_MEIxxxx，长跑进程的 _MEI 目录 mtime 停在启动时刻，
#   会被 Windows 每天 9:20 的 SilentCleanup 判陈旧删除 → 运行中按需加载 DLL 失败 →
#   静默退出（这就是"每隔 2-3 天莫名掉线"的根因）。
#   onedir 把依赖固定释放在 exe 同级的 _internal/，不进 %TEMP%，彻底免疫该清理。
#   BASE_DIR = dirname(sys.executable) 仍指向 dist/，配置/history/lock 位置零变化。
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='NodeTracker',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    icon='app_icon.ico',
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='NodeTracker',
)

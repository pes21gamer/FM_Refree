import sys, hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

from tools.game_layout import FM27_LAYOUT, SUPPORTED_LAYOUTS, layout_for_executable

exe = Path("G:/SteamLibrary/steamapps/common/Football Manager 27/fm.exe")
print("fm27 layout:", FM27_LAYOUT.key, FM27_LAYOUT.display_name)
print("  exe sha256 :", FM27_LAYOUT.executable_sha256)
print("  db root rva: 0x%X" % FM27_LAYOUT.database_root_probe_rva)
print("  team vtable: 0x%X" % FM27_LAYOUT.team_vtable_rva)
print("  club vtable: 0x%X" % FM27_LAYOUT.club_vtable_rva)
print("  date rva   : 0x%X" % FM27_LAYOUT.game_date_rva)
print("supported layouts:", [l.key for l in SUPPORTED_LAYOUTS])

if exe.exists():
    digest = hashlib.sha256(exe.read_bytes()).hexdigest().upper()
    print("actual fm.exe sha256:", digest)
    print("hash matches layout :", digest == FM27_LAYOUT.executable_sha256.upper())
    found = layout_for_executable(str(exe))
    print("layout_for_executable ->", found.key if found else None)
else:
    print("fm.exe not found at", exe)

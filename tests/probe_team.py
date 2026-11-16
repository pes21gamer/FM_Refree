import sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine")); sys.path.insert(0, str(ROOT))

from tools.preview_cup_odds import open_supported_reader
from tools.database_index import resolve_team_club

uid = int(sys.argv[1]) if len(sys.argv) > 1 else 679
started = time.monotonic()
with open_supported_reader() as (path, layout, module, reader):
    print("game:", path)
    print("layout:", layout.key)
    print("module:", hex(module.base_address) if module else None)
    try:
        pair = resolve_team_club(reader, team_id=uid)
        print(f"team {uid}: team=0x{pair.team_address:X} club=0x{pair.club_address:X}")
        print("  name:", reader.team(pair.team_address))
    except Exception as error:
        print("resolve failed:", type(error).__name__, error)
print("elapsed %.1fs" % (time.monotonic() - started))

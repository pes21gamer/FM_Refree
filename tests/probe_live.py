import sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine")); sys.path.insert(0, str(ROOT))

from fm_collector.win32 import find_module, open_process, read_process_memory
from tools.initial_data_audit import GAME_PLUGIN, select_process_layout
from fmref_core import matches
from referee_layout import FM26, FM27

pid, path, layout = select_process_layout()
print("pid:", pid, "layout:", layout.key)
with open_process(pid) as process:
    module = find_module(process, GAME_PLUGIN)
    print("game_plugin.dll:", "loaded" if module else "NOT loaded",
          hex(module.base_address) if module else "", module.size if module else "")
    if module:
        image = read_process_memory(process, module.base_address, module.size) or b""
        print("image bytes:", len(image))
        for name, lay in (("fm26", FM26), ("fm27", FM27)):
            hits = matches(image, lay.pattern)
            print(f"  {name} pattern hits: {len(hits)} {[hex(h) for h in hits[:4]]}")
            for h in hits:
                print("    bytes:", image[h:h+lay.original_size].hex(" "))

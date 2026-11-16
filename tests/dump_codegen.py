import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from referee_layout import FM27
from referee_target_hook import build_hook

CAVE = 0x10000000
level = int(sys.argv[1]) if len(sys.argv) > 1 else 1
original = bytes(b if b is not None else 0 for b in FM27.pattern)[:FM27.original_size]
code, ps, pe, exit_address = build_hook(CAVE, FM27, original, 0x20000000, level)
md = Cs(CS_ARCH_X86, CS_MODE_64)
print(f"FM27 level={level}: {len(code)} bytes, protected 0x{ps:X}-0x{pe:X}")
for ins in md.disasm(code, CAVE):
    mark = ""
    if ins.address == ps: mark = "   ;<< protected_start"
    if ins.address == pe: mark = "   ;<< protected_end"
    print(f"  {ins.address:010X}  {ins.bytes.hex():<26} {ins.mnemonic:<8} {ins.op_str}{mark}")

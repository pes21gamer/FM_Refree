"""打印两份快照中某地址区间的差异（有界切片，快）。"""
import json, mmap, struct, sys

class Snap:
    def __init__(self, path):
        self.f = open(path, 'rb')
        n = struct.unpack('<I', self.f.read(4))[0]
        self.meta = json.loads(self.f.read(n).decode())
        self.seg = {}; off = 0x10000
        for item in self.meta['ranges']:
            self.seg[(item[0], item[1])] = off; off += item[1]
        self.spans = sorted((b, b+s, o) for (b, s), o in self.seg.items())
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
    def read(self, a, n):
        lo, hi = 0, len(self.spans)-1
        while lo <= hi:
            mid = (lo+hi)//2
            low, high, off = self.spans[mid]
            if a < low: hi = mid-1
            elif a+n > high: lo = mid+1
            else:
                o = off + (a-low); return self.mm[o:o+n]
        return None

A = Snap(sys.argv[1]); B = Snap(sys.argv[2])
base = int(sys.argv[3], 0); size = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x100
a = A.read(base, size); b = B.read(base, size)
step = int(sys.argv[5], 0) if len(sys.argv) > 5 else 16
for off in range(0, size, step):
    x, y = a[off:off+step], b[off:off+step]
    mark = '**' if x != y else '  '
    d = ' '.join('+%X:%d>%d' % (i, x[i], y[i]) for i in range(len(x)) if x[i] != y[i])
    print('%s0x%X  A %-46s B %-46s %s' % (mark, base+off, x.hex(' '), y.hex(' '), d))

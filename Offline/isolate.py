"""Give libsodium's internal BLAKE2b symbols their own namespace at link time.
Only edit nlist string entries on a private copy. ranlib regenerates the archive index.
"""
import struct
import sys
from pathlib import Path

names = {b'_blake2b' + s for s in (b'', b'_init', b'_update', b'_init_key', b'_init_param', b'_final')}
definitions = set()
references = set()
data = bytearray(Path(sys.argv[1]).read_bytes())
assert data[:8] == b'!<arch>\n'
pos = 8
while pos < len(data):
    h = data[pos:pos+60]
    assert h[58:] == b'`\n'
    size = int(h[48:58])
    start = pos+60
    end = start+size
    assert end <= len(data)
    pos = end+(size%2)
    name = bytes(h[:16]).strip().rstrip(b'/')
    if name.startswith(b'#1/'):
        count = int(name[3:])
        name = bytes(data[start:start+count]).rstrip(b'\0')
        start += count
    if data[start:start+4] != b'\xcf\xfa\xed\xfe':
        continue
    cmd = start+32
    for _ in range(struct.unpack_from('<I',data,start+16)[0]):
        kind, length = struct.unpack_from('<II',data,cmd)
        assert length >= 8 and cmd+length <= end
        if kind == 2:
            symbols, num, strings, strlen = struct.unpack_from('<IIII',data,cmd+8)
            assert start+strings+strlen <= end and start+symbols+16*num <= end
            for i in range(num):
                idx, flags = struct.unpack_from('<IB',data,start+symbols+16*i)
                where = start+strings+idx
                if not data.startswith(b'_blake2b',where):
                    continue
                sym = bytes(data[where:data.index(0,where,start+strings+strlen)])
                if sym not in names:
                    continue
                print(name,sym,flags)
                if name.startswith(b'libsodium_la-'):
                    (definitions if flags & 0xe else references).add(sym)
                    data[where:where+8] = b'_sodB2b_'
        cmd += length
assert definitions == names and references
Path(sys.argv[2]).write_bytes(data)

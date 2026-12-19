"""Scope the LIEF logger file-open import and six libsodium symbols. Rebuild the archive index with ranlib.
Mach-O symbol names can share suffixes. Append new names and redirect only those
nlist entries. Never write into existing strings, sections or machine code.
"""
import struct
import sys
from pathlib import Path

names = {b'_blake2b' + s for s in (b'', b'_init', b'_update', b'_init_key', b'_init_param', b'_final')}
definitions, references = set(), set()
logger_imports = 0
data = Path(sys.argv[1]).read_bytes()
assert data[:8] == b'!<arch>\n'
out = bytearray(data[:8])
pos = 8
while pos < len(data):
    h = bytearray(data[pos:pos+60])
    assert h[58:] == b'`\n'
    size = int(h[48:58])
    start = pos+60
    end = start+size
    assert end <= len(data)
    pos = end+(size%2)
    name = bytes(h[:16]).strip().rstrip(b'/')
    if name.startswith(b'#1/'):
        count = int(name[3:])
        name = data[start:start+count].rstrip(b'\0')
        start += count
    if name.startswith(b'__.SYMDEF'):
        continue
    # Only the LIEF implementation, never other archive members or imported files.
    logger = (name == b'logging.cpp.o' and
              data.find(b'/tmp/lief.log\0', start, end) >= 0 and
              data.find(b'create_basic_logger_mt', start, end) >= 0)
    if not logger and name not in (b'libsodium_la-blake2b-ref.o',b'libsodium_la-generichash_blake2b.o'):
        out += data[end-size-60:pos]
        continue
    obj = bytearray(data[start:end])
    assert obj[:4] == b'\xcf\xfa\xed\xfe'
    cmd = 32
    for _ in range(struct.unpack_from('<I',obj,16)[0]):
        kind, length = struct.unpack_from('<II',obj,cmd)
        assert length >= 8 and cmd+length <= len(obj)
        if kind == 2:
            symbols, num, strings, strlen = struct.unpack_from('<IIII',obj,cmd+8)
            assert strings+strlen <= len(obj) and len(obj)-strings-strlen < 16
            for i in range(num):
                entry = symbols+16*i
                idx, flags = struct.unpack_from('<IB',obj,entry)
                at = strings+idx
                sym = bytes(obj[at:obj.index(0,at,strings+strlen)])
                if logger and sym == b'_fopen' and flags == 1:
                    struct.pack_into('<I',obj,entry,len(obj)-strings)
                    obj.extend(b'_studioLiefOpen\0')
                    logger_imports += 1
                elif not logger and sym in names:
                    (definitions if flags & 0xe else references).add(sym)
                    struct.pack_into('<I',obj,entry,len(obj)-strings)
                    obj.extend(b'_studio_sodium'+sym+b'\0')
            obj.extend(bytes((-len(obj))%8))
            struct.pack_into('<I',obj,cmd+20,len(obj)-strings)
        cmd += length
    member = data[end-size:start]+obj
    h[48:58] = str(len(member)).encode().ljust(10)
    out += h+member
    if len(member)%2:
        out += b'\n'
assert logger_imports == 1, "Expected exactly one LIEF fopen import"
assert definitions == names and references
Path(sys.argv[2]).write_bytes(out)

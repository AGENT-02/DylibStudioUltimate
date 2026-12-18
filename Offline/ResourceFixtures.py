import base64, pathlib, random, struct, sys, zlib
root=pathlib.Path(sys.argv[1])
def chunk(kind,body):
    return struct.pack('>I',len(body))+kind+body+struct.pack('>I',zlib.crc32(kind+body))
def png(size,content):
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',size,size,8,6,0,0,0))+chunk(b'IDAT',zlib.compress(content))+chunk(b'IEND',b'')
rng=random.Random(100)
raw=b''.join(b'\x00'+rng.randbytes(4*64) for _ in range(64))
(root/'Icon.png').write_bytes(png(64,raw))
small=png(24,(b'\x00'+b'\x80\x30\xfa\xb0'*24)*24)
(root/'New.png').write_bytes(small)
(root/'Ordinary.framework'/'Logo.png').write_bytes(small)
(root/'ImageData.h').write_text('const char *image_literal(void) { return "data:image/png;base64,'+base64.b64encode(small).decode()+'"; }\n')

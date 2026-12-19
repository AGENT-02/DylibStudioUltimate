"""Generate independent inputs for the installed Apple assembler and linker."""
import pathlib,sys
root=pathlib.Path(sys.argv[1])
with (root/"bulk.bin").open("wb") as out:
    out.truncate(129*1024*1024)
with (root/"strings.bin").open("wb") as out:
    for i in range(250050):
        out.write(f"Navigation item {i:06d}\0".encode())
(root/"many.s").write_text(f"""
.section __TEXT,__cstring,cstring_literals
Lstrings:
.incbin "{root}/strings.bin"
.section __TEXT,__text,regular,pure_instructions
.globl _fixture_label
_fixture_label:
    adrp x0, Lstrings@PAGE
    add x0, x0, Lstrings@PAGEOFF
    ret
""")

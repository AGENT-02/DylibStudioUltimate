// Called with a writable buffer of at least 32 bytes. The final string is absent from storage.
.section __TEXT,__const
.p2align 3
Lhidden:
.asciz "Advanced controls"
Lfirst:
.asciz "Account "
Lsecond:
.asciz "options"
.section __DATA_CONST,__const
.p2align 3
Lother:
.asciz "Display preferences"
.section __TEXT,__cstring,cstring_literals
Lencoded:
.asciz "VXBkYXRlIG1lbnU="
.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _hidden_title
_hidden_title:
    adrp x0, Lhidden@PAGE
    add x0,x0,Lhidden@PAGEOFF
    ret
.globl _encoded_title
_encoded_title:
    adrp x0, Lencoded@PAGE
    add x0,x0,Lencoded@PAGEOFF
    ret
.globl _make_label
_make_label:
    stp x29,x30,[sp,#-16]!
    mov x29,sp
    adrp x1,Lfirst@PAGE
    add x1,x1,Lfirst@PAGEOFF
    bl _strcpy
    adrp x1,Lsecond@PAGE
    add x1,x1,Lsecond@PAGEOFF
    bl _strcat
    ldp x29,x30,[sp],#16
    ret
.globl _preferences
_preferences:
    adrp x0, Lother@PAGE
    add x0,x0,Lother@PAGEOFF
    ret

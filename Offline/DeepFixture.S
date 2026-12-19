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
.asciz "5469746c65206d656e75"
.asciz "Change%20color"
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

.section __TEXT,__const
.p2align 4
Lraw0:
.byte 147,221,222,150,173,116,98,56,63,229,117,74,23,189,145
.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _fixture_loop0
_fixture_loop0:
    sub sp,sp,#128
    mov w8,#0
    mov x9,#0
    adrp x10,Lraw0@PAGE
    add x10,x10,Lraw0@PAGEOFF
    ldr x11,[x10]
    str x11,[sp,#64]
    ldr w11,[x10,#8]
    str w11,[sp,#72]
    ldrh w11,[x10,#12]
    strh w11,[sp,#76]
    ldrb w11,[x10,#14]
    strb w11,[sp,#78]
    mov w10,#37
    str w10,[sp,#8]
    mov w10,#125
    str w10,[sp,#4]
    mov w10,#19
    str w10,[sp]
    add x10,sp,#64
    mov w11,#8
    add x12,sp,#16
Literate0:
    ldrb w13,[x10,x9]
    ldr w14,[sp]
    and w15,w9,#7
    lsl w14,w14,w15
    ldr w16,[sp]
    sub w15,w11,w15
    lsr w15,w16,w15
    orr w14,w15,w14
    ldr w15,[sp,#4]
    eor w13,w15,w13
    eor w13,w13,w14
    add w13,w8,w13
    ldr w14,[sp,#8]
    eor w13,w13,w14
    strb w13,[x12,x9]
    add x9,x9,#1
    add w8,w8,#7
    cmp x9,#15
    b.ne Literate0
    ldrb w0,[sp,#16]
    add sp,sp,#128
    ret

.section __TEXT,__const
.p2align 4
Lraw1:
.byte 36,28,108,224,10,8,162,165,105,64,217,45,201,30,168,228,163,154,159,175,137,91,238,238,249,218,93,238,73,156,42,85,45,69,41,34,193,18,157
.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _fixture_loop1
_fixture_loop1:
    sub sp,sp,#128
    mov w8,#0
    mov x9,#0
    adrp x10,Lraw1@PAGE
    add x10,x10,Lraw1@PAGEOFF
    ldr q0,[x10]
    str q0,[sp,#64]
    ldr q0,[x10,#16]
    str q0,[sp,#80]
    ldr w11,[x10,#32]
    str w11,[sp,#96]
    ldrh w11,[x10,#36]
    strh w11,[sp,#100]
    ldrb w11,[x10,#38]
    strb w11,[sp,#102]
    mov w10,#38
    str w10,[sp,#8]
    mov w10,#126
    str w10,[sp,#4]
    mov w10,#20
    str w10,[sp]
    add x10,sp,#64
    mov w11,#8
    add x12,sp,#16
Literate1:
    ldrb w13,[x10,x9]
    ldr w14,[sp]
    and w15,w9,#7
    lsl w14,w14,w15
    ldr w16,[sp]
    sub w15,w11,w15
    lsr w15,w16,w15
    orr w14,w15,w14
    ldr w15,[sp,#4]
    eor w13,w15,w13
    eor w13,w13,w14
    add w13,w8,w13
    ldr w14,[sp,#8]
    eor w13,w13,w14
    strb w13,[x12,x9]
    add x9,x9,#1
    add w8,w8,#8
    cmp x9,#39
    b.ne Literate1
    ldrb w0,[sp,#16]
    add sp,sp,#128
    ret

.section __TEXT,__const
.p2align 4
Lraw2:
.byte 147,221,222,150,173,116,98,56,63,229,117,74,23,189,145
.section __DATA,__data
.p2align 3
Lpointer:
.quad Lraw2
.section __TEXT,__text,regular,pure_instructions
.p2align 2
.globl _fixture_loop2
_fixture_loop2:
    stp x29,x30,[sp,#-16]!
    mov x29,sp
    sub sp,sp,#128
    mov w8,#0
    mov x9,#0
    adrp x10,Lpointer@PAGE
    ldr x10,[x10,Lpointer@PAGEOFF]
    ldr x10,[x10]
    stur x10,[x29,#-96]
    adrp x10,Lraw2@PAGE
    add x10,x10,Lraw2@PAGEOFF
    ldr x11,[x10]
    str x11,[sp,#64]
    ldr w11,[x10,#8]
    str w11,[sp,#72]
    ldrh w11,[x10,#12]
    strh w11,[sp,#76]
    ldrb w11,[x10,#14]
    strb w11,[sp,#78]
    mov w10,#37
    str w10,[sp,#8]
    mov w10,#125
    str w10,[sp,#4]
    mov w10,#19
    str w10,[sp]
    add x10,sp,#64
    mov w11,#8
    add x12,sp,#16
Literate2:
    ldrb w13,[x10,x9]
    ldr w14,[sp]
    and w15,w9,#7
    lsl w14,w14,w15
    ldr w16,[sp]
    sub w15,w11,w15
    lsr w15,w16,w15
    orr w14,w15,w14
    ldr w15,[sp,#4]
    eor w13,w15,w13
    eor w13,w13,w14
    add w13,w8,w13
    ldr w14,[sp,#8]
    eor w13,w13,w14
    strb w13,[x12,x9]
    add x9,x9,#1
    add w8,w8,#7
    cmp x9,#15
    b.ne Literate2
    ldrb w0,[sp,#16]
    add sp,sp,#128
    ldp x29,x30,[sp],#16
    ret

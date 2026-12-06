// Isolated test procedures for four arithmetic operations in the self-fixture.
// Paths containing BRK must never be evaluated or rewritten just because they look unusual.
.text
.p2align 2
.global offset_case
.type offset_case, %function
offset_case:
    add w9, w0, #1
    mul w9, w9, w0
    tbnz w9, #0, .Lbad
    add w0,w0,#17
    ret
.Lbad:
    brk #0
.size offset_case, .-offset_case

.global total_case
.type total_case, %function
total_case:
    eor w8,w0,w1
    and w9,w0,w1
    add w0,w8,w9,lsl #1
    ret
.size total_case, .-total_case

.global bonus_case
.type bonus_case, %function
bonus_case:
    mov w8,#12
.Ldispatch:
    cmp w8,#12
    b.eq .Ltest
    cmp w8,#4
    b.eq .Lsmall
    cmp w8,#9
    b.eq .Lbig
    brk #0
.Ltest:
    cmp w0,#1
    mov w10,#4
    mov w11,#9
    csel w8,w10,w11,lt
    b .Ldispatch
.Lsmall:
    mov w0,#3
    ret
.Lbig:
    add w0,w0,#10
    ret
.size bonus_case, .-bonus_case

.global max_case
.type max_case, %function
max_case:
    adr x10,.Lfirst
    adr x11,.Lsecond
    cmp w0,w1
    csel x12,x10,x11,gt
    br x12
.Lsecond:
    mov w0,w1
.Lfirst:
    ret
.size max_case, .-max_case

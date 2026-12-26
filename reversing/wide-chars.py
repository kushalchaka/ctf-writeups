from pwn import *
import re

elf = ELF('./guesspasswordw')
io = elf.process()

# leaked hex values from password
password = [0x00000048, 0x00002147, 0x00002113, 0x0001d4c1,
            0x00000030, 0x00000020, 0x0001d4e4, 0x0000057c,
            0x0000026a, 0x0001d588, 0x000003bf, 0x00002146,
            0x0000212e, 0x0000ff01, 0x00000020, 0x0001f44d]

# chr() converts each integer into its unicode character
formatted_password = "".join([chr(v) for v in password])

# encode with utf-8
encoded_password = formatted_password.encode('utf-8')

io.sendline(encoded_password)

sleep(0.5)
io.sendline(b"cat flag")
flag = re.search(br'candl\{[ -z|~]*}', io.recvregex(br'candl\{[ -z|~]*}')).group(0)
print(flag.decode())

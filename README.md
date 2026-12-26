# CTF writeups

My Python solutions and notes for 79 CTF challenges. Most of these are Linux pwn challenges I worked on with pwntools and GDB.

| Topic | Challenges | What's in here |
| --- | ---: | --- |
| [Reverse engineering](reversing/README.md) | 1 | Decoding wide characters and converting them to UTF-8 |
| [Stack overflows](stack/README.md) | 14 | ret2win, stack pivots, and a couple of interpreters |
| [Shellcode](shellcode/README.md) | 22 | Size limits, bad characters, and figuring out where my input ended up |
| [Binary mitigations](mitigations/README.md) | 13 | DEP, stack cookies, and ASLR |
| [ROP](rop/README.md) | 10 | File I/O, page permissions, and libc leaks on x86 and x86-64 |
| [Memory access and format strings](memory/README.md) | 12 | Arbitrary reads and writes, GOT entries, and format string bugs |
| [Heap exploitation](heap/README.md) | 7 | Heap overflows, unsafe unlink, and off-by-one errors |

I kept the original level numbers, so there are a few gaps. I counted the 32-bit and 64-bit builds separately.

A lot of the scripts assume a specific binary, libc version, or directory layout from the challenge. I've included my scripts and notes here and left out the binaries and flags.

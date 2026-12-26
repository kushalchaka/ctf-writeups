[Back to the list](../README.md)

# Heap exploitation

In Babyheap the program asks for 35 bytes, but the next object starts 48 bytes away. My notes in the script break down where those extra 13 bytes went. The allocator's bookkeeping comes up again in the unlink levels.

## Adjacent objects

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [Crackme2](null-input.py) | Null-byte input | The submitted input fills the field with zero bytes. A C string ends at the first zero, so the amount of data read and the visible string length differ. |
| [Babyheap](callback-overflow.py) | Function pointer overwrite | The allocator rounded up the requested size. The distance to the neighboring callback included that extra space. |
| [Heap Overflow](got-overwrite.py) | Pointer corruption | An overflow changed a neighboring pointer. A second copy used that pointer as its destination, affecting a later library call. |
| [Heap Overflow 2](libc-leak-overwrite.py) | Pointer corruption and disclosure | The program returned to its input routine, which exposed a library address. The next pass used the updated view of memory. |

## Allocator metadata

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [Unlink](unsafe-unlink.py) | Unsafe unlink | Removing a free block updates links in neighboring blocks. In this build, corrupted links changed the pointer used by a comparison. |
| [Unlink 2](unsafe-unlink-2.py) | Unsafe unlink | I tried the same layout from Unlink here and it worked again. |
| [Off by One](off-by-one-unlink.py) | Size-field corruption | A boundary error changed how the allocator interpreted the preceding block. That made bytes in the user buffer look like bookkeeping data. |

Compare the one-byte overwrite here with [BOF 07 and 08](../stack/README.md#frame-pointers), where the neighboring value belongs to a stack frame.

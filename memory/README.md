[Back to the list](../README.md)

# Memory access and format strings

One detail that caught me on the 64-bit format string levels was the size of the random number. It was still only four bytes. That's why my scripts only keep part of the printed value.

## Reads and writes

I used the Global Offset Table (GOT) in all four of these. The first two scripts read a library address from it. The other two change where a function call goes.

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [SR 1](libc-leak.py) | Library disclosure | A line of output contained the resolved address of a library function. The second input depended on that particular process's library layout. |
| [AR 2](got-read.py) | Arbitrary read | The program accepted a memory address and returned a whole pointer. That removed the need to interpret a line of text as a pointer. |
| [AW 1](got-overwrite.py) | Arbitrary write | A write changed which function handled the next formatted output call. The destination function was already present in the executable. |
| [AW 2](got-read-write.py) | Combined read and write | This time the destination belonged to a randomized library. The read established its current location and the write changed the call destination. |

## Format strings

| Challenge | Sources | Notes |
| :--- | :--- | :--- |
| Read 1 | [32-bit](fmt-stack-32.py) · [64-bit](fmt-stack-64.py) | The format string exposed a nearby random value. On the 64-bit build the printed slot was wider than the value the program checked. |
| Read 2 | [32-bit](fmt-stack-offset-32.py) · [64-bit](fmt-stack-offset-64.py) | The value sat farther away in the stack frame. I compared the stack layout with the argument positions seen by the formatter. |
| Arbitrary read | [32-bit](fmt-read-32.py) · [64-bit](fmt-read-64.py) | The formatter interpreted a supplied pointer as a string address, exposing the bytes of a global variable. The 64-bit script hands control back to me after submitting the value. |
| Arbitrary write | [32-bit](fmt-write-32.py) · [64-bit](fmt-write-64.py) | A format conversion wrote the character count into a global variable. The 32-bit solution delegates the count calculation to pwntools. The 64-bit version records it explicitly. |

The same indirect-call mechanism turns up in [Heap Overflow 1 and 2](../heap/README.md#adjacent-objects).

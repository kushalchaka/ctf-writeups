[Back to the list](../README.md)

# Reverse engineering

## GuessPasswordW

The hex values I found were Unicode code points. I used Python’s `chr()` to turn each one into a character, then encoded the resulting string as UTF-8 for the program.

[wide-chars.py](wide-chars.py)

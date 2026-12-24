# UNSIGNAL AES (uaes) - AES-256 file encryption, standard or keyfile-keyed (BYOK)

Two Windows command line programs, plain C, no dependencies.

    uaesencode -aes  <password> <infile> <outfile>
    uaesencode -uaes <keyfile>  <infile> <outfile>
    uaesdecode -aes  <password> <infile> <outfile>
    uaesdecode -uaes <keyfile>  <infile> <outfile>

No arguments prints help. Exit code 0 on success, 1 on any error.

## -aes

Standard AES-256. The key is SHA-256 of the password; the round keys come from the FIPS-197 key
schedule. Output is 16 random IV bytes followed by AES-256-CBC ciphertext with PKCS#7 padding,
which is exactly what `openssl enc -aes-256-cbc -K <sha256(password)> -iv <first 16 bytes>`
produces for the rest of the file (checked byte for byte in tools/test.sh).

## -uaes (UNSIGNAL AES)

The same cipher with the key schedule removed and the file laid out as an UNSIGNAL file with
AES-CBC in the data slot. The keyfile is read, its first and last 10% are skipped, and the middle
80% is the region every address points into. A JPEG is the natural keyfile: its compressed data is
effectively random, it is megabytes long, and a camera-fresh one exists nowhere else.

Layout. Every header field is a 16-bit little-endian address into the region (taken mod the
region length), never a value; the value is whatever keyfile byte the address points at:

    [OFFlo][OFFhi][PFX][SFX]    4 addresses, 8 bytes
    [prefix]                    random bytes, length = keyfile[PFX]  (10 to 255)
    [IV addresses]              16 addresses, 32 bytes; IV byte i = keyfile[address i]
    [AES-CBC ciphertext]        PKCS#7 padded
    [suffix]                    random bytes, length = keyfile[SFX]  (10 to 255)

Round keys. The region is read round-robin as the round keys, 240 bytes per 16-byte block
(15 round keys of 16), consecutive, wrapping at the end of the region, starting at the indirected
offset: the 16-bit value (keyfile[OFFhi] << 8 | keyfile[OFFlo]) scaled across the region, so every
file uses a different stretch of the keyfile. No derivation; the keyfile bytes are the round keys.

IV. 16 positions in the region are drawn at random and the byte at each is one byte of the IV.
Only the addresses are written; the IV itself is never on the wire, and the IV space is the region
size to the 16th power, so IVs do not repeat in practice.

Prefix and suffix. Random bytes of lengths read through the keyfile, so where the ciphertext
starts and ends is not visible without it. Output size is 8 + prefix + 32 + padded length + suffix,
between 68 and 558 bytes more than the input.

The encoder chooses header addresses whose keyfile bytes hold the wanted values (any byte for the
offset, 10 to 255 for the lengths), so the region must contain such bytes in its first 64 KB; any
JPEG does.

Any keyfile whose middle 80% is at least 1 byte works (2 bytes or more of file); it wraps. A bigger
keyfile goes longer before a round key is reused (64 KB region: 273 blocks, 4 KB of data per start).

## Decoding

uaesdecode resolves the header through the keyfile, locates the ciphertext, decrypts, and checks
the PKCS#7 padding. A wrong password, wrong keyfile, wrong option or damaged file fails the layout
or padding check and nothing is written. The padding check is 1 in 256 to pass by chance on wrong
input, so it is a sanity check, not an authentication tag.

## Files

- uaesencode.c, uaesdecode.c - the two programs
- uaescommon.h - shared: AES-256 block encrypt/decrypt with caller-supplied round keys, key
  schedule, SHA-256, keyfile region, address resolution and address finding, round-robin round
  keys from an indirected start, IV from addresses, file I/O, randomness (rand_s on Windows,
  /dev/urandom elsewhere)
- build.bat - MinGW by default, `build.bat msvc` for Visual C++
- tools/test.sh - builds with gcc and runs the checks (see its header); last run: ALL OK

(c) Cyborg Unicorn

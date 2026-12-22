# zaes - AES-256 file encryption, standard or keyfile-keyed (BYOK)

Two Windows command line programs, plain C, no dependencies.

    zaesencode -aes  <password> <infile> <outfile>
    zaesencode -zaes <keyfile>  <infile> <outfile>
    zaesdecode -aes  <password> <infile> <outfile>
    zaesdecode -zaes <keyfile>  <infile> <outfile>

No arguments prints help. Exit code 0 on success, 1 on any error.

## -aes

Standard AES-256. The key is SHA-256 of the password; the round keys come from the FIPS-197 key
schedule. Output is 16 random IV bytes followed by AES-256-CBC ciphertext with PKCS#7 padding,
which is exactly what `openssl enc -aes-256-cbc -K <sha256(password)> -iv <first 16 bytes>`
produces for the rest of the file (checked byte for byte in tools/test.sh).

## -zaes

The same cipher with the key schedule removed. The keyfile is read, its first and last 10%s
are skipped, and the middle 80% is read round-robin as the round keys: 240 bytes per 16-byte
block (15 round keys of 16), consecutive, wrapping at the end of the region. No derivation; the
keyfile bytes are the round keys. A JPEG is a fine keyfile; a random file is a better one.

The IV also comes from the keyfile: 16 positions in the middle 80% are drawn at random, the byte
at each is one byte of the IV, and only the 16 positions (2 bytes each, little-endian, 32 bytes in
front of the output) are written. The IV itself is never on the wire; without the keyfile the
addresses mean nothing, and the IV space is the region size to the 16th power, so IVs do not
repeat in practice. Output is 32 + padded length, against 16 + padded length for -aes.

Any keyfile whose middle 80% is at least 1 byte works (2 bytes or more of file); it wraps. A bigger keyfile goes longer before a
round key is reused (64 KB middle region: 273 blocks, 4 KB of data).

## Decoding

zaesdecode checks the PKCS#7 padding after decryption. A wrong password, wrong keyfile, wrong option
or damaged file fails that check and nothing is written. The check is 1 in 256 to pass by chance
on wrong input, so it is a sanity check, not an authentication tag.

## Files

- zaesencode.c, zaesdecode.c - the two programs
- zaescommon.h - shared: AES-256 block encrypt/decrypt with caller-supplied round keys, key
  schedule, SHA-256, keyfile region, round-robin round keys and address-selected IV, file I/O, IV randomness (rand_s on Windows,
  /dev/urandom elsewhere)
- build.bat - MinGW by default, `build.bat msvc` for Visual C++
- tools/test.sh - builds with gcc and runs the checks (see its header); last run: ALL OK

(c) Cyborg Unicorn

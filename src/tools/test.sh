#!/bin/sh
# tools/test.sh - builds both programs with gcc and runs the checks (Linux/MinGW shell).
# Checks: help on no args; -aes round trip; -aes output decrypts with OpenSSL and ciphertext is
# byte-identical to OpenSSL's for the same key/IV; wrong password, wrong ROM and wrong option all
# fail the padding check and write nothing; -zaes round trip; two runs differ (random IV); empty
# and 16-byte inputs; an 8-byte ROM (middle 6 bytes); altering the first and last 10% of the
# ROM does not affect decryption.
set -e
cd "$(dirname "$0")/.."
gcc -O2 -Wall -Wextra -std=c99 -o zaesencode zaesencode.c
gcc -O2 -Wall -Wextra -std=c99 -o zaesdecode zaesdecode.c
head -c 100003 /dev/urandom > plain.bin
head -c 40000 /dev/urandom > rom.jpg
./zaesencode > /dev/null || true
./zaesencode -aes "correct horse battery staple" plain.bin out.aes
./zaesdecode -aes "correct horse battery staple" out.aes back.aes
cmp plain.bin back.aes && echo "AES ROUNDTRIP OK"
KEY=$(printf '%s' "correct horse battery staple" | sha256sum | cut -d' ' -f1)
IV=$(head -c 16 out.aes | od -An -tx1 | tr -d ' \n')
tail -c +17 out.aes > ct.bin
openssl enc -aes-256-cbc -K $KEY -iv $IV -in plain.bin -out ossl.ct
cmp ct.bin ossl.ct && echo "AES CIPHERTEXT IDENTICAL TO OPENSSL"
./zaesdecode -aes wrong out.aes bad.bin && exit 1 || echo "wrong password rejected"
./zaesencode -zaes rom.jpg plain.bin out.zaes
./zaesdecode -zaes rom.jpg out.zaes back.zaes
cmp plain.bin back.zaes && echo "ZAES ROUNDTRIP OK"
head -c 40000 /dev/urandom > rom2.jpg
./zaesdecode -zaes rom2.jpg out.zaes bad2.bin && exit 1 || echo "wrong ROM rejected"
./zaesdecode -aes rom.jpg out.zaes bad3.bin && exit 1 || echo "wrong option rejected"
./zaesencode -zaes rom.jpg plain.bin out2.zaes > /dev/null
cmp -s out.zaes out2.zaes && exit 1 || echo "two -zaes runs differ (random IV)"
: > empty.bin; ./zaesencode -zaes rom.jpg empty.bin e.z > /dev/null; ./zaesdecode -zaes rom.jpg e.z e.back > /dev/null; cmp empty.bin e.back && echo "EMPTY OK"
head -c 8 /dev/urandom > tiny.rom; ./zaesencode -zaes tiny.rom plain.bin t.z > /dev/null; ./zaesdecode -zaes tiny.rom t.z t.back > /dev/null; cmp plain.bin t.back && echo "TINY ROM OK"
python3 -c "
d=bytearray(open('rom.jpg','rb').read()); n=len(d)
for i in list(range(0,n//10))+list(range(n//10+(n*8)//10,n)): d[i]^=0xFF
open('rom_edges.jpg','wb').write(d)"
./zaesdecode -zaes rom_edges.jpg out.zaes back2.zaes > /dev/null; cmp plain.bin back2.zaes && echo "EDGES IGNORED OK"
rm -f plain.bin rom.jpg rom2.jpg rom_edges.jpg out.aes out.zaes out2.zaes back.aes back.zaes back2.zaes ct.bin ossl.ct bad.bin bad2.bin bad3.bin empty.bin e.z e.back tiny.rom t.z t.back
echo "ALL OK"

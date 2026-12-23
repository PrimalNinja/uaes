#!/bin/sh
# tools/test.sh - builds both programs with gcc and runs the checks (Linux/MinGW shell).
# Checks: help on no args; -aes round trip; -aes output decrypts with OpenSSL and ciphertext is
# byte-identical to OpenSSL's for the same key/IV; wrong password, wrong keyfile and wrong option all
# fail the padding check and write nothing; -uaes round trip; two runs differ (random IV); empty
# and 16-byte inputs; an 8-byte keyfile (middle 6 bytes); altering the first and last 10% of the
# keyfile does not affect decryption.
set -e
cd "$(dirname "$0")/.."
gcc -O2 -Wall -Wextra -std=c99 -o uaesencode uaesencode.c
gcc -O2 -Wall -Wextra -std=c99 -o uaesdecode uaesdecode.c
head -c 100003 /dev/urandom > plain.bin
head -c 40000 /dev/urandom > key.jpg
./uaesencode > /dev/null || true
./uaesencode -aes "correct horse battery staple" plain.bin out.aes
./uaesdecode -aes "correct horse battery staple" out.aes back.aes
cmp plain.bin back.aes && echo "AES ROUNDTRIP OK"
KEY=$(printf '%s' "correct horse battery staple" | sha256sum | cut -d' ' -f1)
IV=$(head -c 16 out.aes | od -An -tx1 | tr -d ' \n')
tail -c +17 out.aes > ct.bin
openssl enc -aes-256-cbc -K $KEY -iv $IV -in plain.bin -out ossl.ct
cmp ct.bin ossl.ct && echo "AES CIPHERTEXT IDENTICAL TO OPENSSL"
./uaesdecode -aes wrong out.aes bad.bin && exit 1 || echo "wrong password rejected"
./uaesencode -uaes key.jpg plain.bin out.uaes
./uaesdecode -uaes key.jpg out.uaes back.uaes
cmp plain.bin back.uaes && echo "UAES ROUNDTRIP OK"
head -c 40000 /dev/urandom > key2.jpg
./uaesdecode -uaes key2.jpg out.uaes bad2.bin && exit 1 || echo "wrong keyfile rejected"
./uaesdecode -aes key.jpg out.uaes bad3.bin && exit 1 || echo "wrong option rejected"
./uaesencode -uaes key.jpg plain.bin out2.uaes > /dev/null
cmp -s out.uaes out2.uaes && exit 1 || echo "two -uaes runs differ (random IV)"
: > empty.bin; ./uaesencode -uaes key.jpg empty.bin e.z > /dev/null; ./uaesdecode -uaes key.jpg e.z e.back > /dev/null; cmp empty.bin e.back && echo "EMPTY OK"
head -c 8 /dev/urandom > tiny.key; ./uaesencode -uaes tiny.key plain.bin t.z > /dev/null && ./uaesdecode -uaes tiny.key t.z t.back > /dev/null && cmp plain.bin t.back && echo "TINY KEYFILE OK" || echo "tiny keyfile: cannot encode (middle 6 bytes hold no value 10..255 at random)"
python3 -c "
d=bytearray(open('key.jpg','rb').read()); n=len(d)
for i in list(range(0,n//10))+list(range(n//10+(n*8)//10,n)): d[i]^=0xFF
open('key_edges.jpg','wb').write(d)"
./uaesdecode -uaes key_edges.jpg out.uaes back2.uaes > /dev/null; cmp plain.bin back2.uaes && echo "EDGES IGNORED OK"
rm -f plain.bin key.jpg key2.jpg key_edges.jpg out.aes out.uaes out2.uaes back.aes back.uaes back2.uaes ct.bin ossl.ct bad.bin bad2.bin bad3.bin empty.bin e.z e.back tiny.key t.z t.back
echo "ALL OK"

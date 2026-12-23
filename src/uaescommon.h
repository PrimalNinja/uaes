/* uaescommon.h - shared code for uaesencode.c and uaesdecode.c
 *
 * AES-256 block encrypt / decrypt (FIPS-197), with the 240 bytes of round keys supplied by the
 * caller, so the same block code serves both modes:
 *
 *   -aes   round keys from the standard key schedule on SHA-256(password)
 *   -uaes  round keys taken round-robin from the middle 80% of a KEYFILE file, no schedule
 *
 * Both modes use CBC with PKCS#7 padding. -aes writes 16 random IV bytes in front of the
 * output. -uaes is UNSIGNAL AES: the file is laid out as an UNSIGNAL file with AES-CBC in the
 * data slot. Every parameter is an address into the keyfile's middle 80% (16-bit little-endian,
 * taken mod the region length), never a value:
 *
 *   [OFFlo][OFFhi][PFX][SFX]         4 addresses, 8 bytes
 *   [prefix]                         random bytes, length = keyfile[PFX] (10..255)
 *   [IV addresses]                   16 addresses, 32 bytes; IV byte i = keyfile[address i]
 *   [AES-CBC ciphertext]             PKCS#7 padded
 *   [suffix]                         random bytes, length = keyfile[SFX] (10..255)
 *
 * The round-key walk starts at (keyfile[OFFhi] << 8 | keyfile[OFFlo]) scaled over the region,
 * 240 bytes per block, wrapping. Nothing readable is on the wire without the keyfile. Plain C, no dependencies beyond the C library (and rand_s on Windows).
 *
 * Build (MinGW):  gcc -O2 -o uaesencode.exe uaesencode.c
 *                 gcc -O2 -o uaesdecode.exe uaesdecode.c
 * Build (MSVC):   cl /O2 uaesencode.c
 *                 cl /O2 uaesdecode.c
 */

#ifndef UAESCOMMON_H
#define UAESCOMMON_H

#ifdef _WIN32
#define _CRT_RAND_S
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define UAES_ROUNDKEY_BYTES 240
#define UAES_BLOCK_BYTES 16
#define UAES_ADDRESS_BYTES 2
#define UAES_IVADDR_BYTES (UAES_BLOCK_BYTES * UAES_ADDRESS_BYTES)
#define UAES_ZHEADER_BYTES (4 * UAES_ADDRESS_BYTES)
#define UAES_PAD_MIN 10

typedef struct
{
	const uint8_t *pbyData;
	size_t intStart;
	size_t intLength;
} uaesRom;

static uint8_t g_arrbySbox[256];
static uint8_t g_arrbyInvSbox[256];

/* ---- private (alphabetical) ---- */

static uint8_t uaesMul(uint8_t byA_a, uint8_t byB_a)
{
	uint8_t byA;
	uint8_t byB;
	uint8_t byP;
	uint8_t byHigh;
	int intI;

	byA = byA_a;
	byB = byB_a;
	byP = 0;

	for (intI = 0; intI < 8; intI = intI + 1)
	{
		if ((byB & 1) != 0)
		{
			byP = (uint8_t)(byP ^ byA);
		}
		byHigh = (uint8_t)(byA & 0x80);
		byA = (uint8_t)(byA << 1);
		if (byHigh != 0)
		{
			byA = (uint8_t)(byA ^ 0x1B);
		}
		byB = (uint8_t)(byB >> 1);
	}

	return byP;
}

static uint32_t uaesRotr32(uint32_t intX_a, int intN_a)
{
	return (intX_a >> intN_a) | (intX_a << (32 - intN_a));
}

/* ---- public (alphabetical) ---- */

static void uaesAddRoundKey(uint8_t *pbyState_a, const uint8_t *pbyRoundKeys_a, int intRound_a)
{
	int intI;

	for (intI = 0; intI < 16; intI = intI + 1)
	{
		pbyState_a[intI] = (uint8_t)(pbyState_a[intI] ^ pbyRoundKeys_a[intRound_a * 16 + intI]);
	}
}

static void uaesBuildTables(void)
{
	int intA;
	int intB;
	int intInv;
	int intS;

	for (intA = 0; intA < 256; intA = intA + 1)
	{
		intInv = 0;
		if (intA != 0)
		{
			for (intB = 1; intB < 256; intB = intB + 1)
			{
				if (uaesMul((uint8_t)intA, (uint8_t)intB) == 1)
				{
					intInv = intB;
				}
			}
		}

		intS = intInv;
		intS = intS ^ (((intInv << 1) | (intInv >> 7)) & 0xFF);
		intS = intS ^ (((intInv << 2) | (intInv >> 6)) & 0xFF);
		intS = intS ^ (((intInv << 3) | (intInv >> 5)) & 0xFF);
		intS = intS ^ (((intInv << 4) | (intInv >> 4)) & 0xFF);
		intS = intS ^ 0x63;

		g_arrbySbox[intA] = (uint8_t)intS;
	}

	for (intA = 0; intA < 256; intA = intA + 1)
	{
		g_arrbyInvSbox[g_arrbySbox[intA]] = (uint8_t)intA;
	}
}

static void uaesDecryptBlock(const uint8_t *pbyRoundKeys_a, uint8_t *pbyBlock_a)
{
	uint8_t arrbyOld[16];
	int intRound;
	int intR;
	int intC;
	uint8_t byA0;
	uint8_t byA1;
	uint8_t byA2;
	uint8_t byA3;

	uaesAddRoundKey(pbyBlock_a, pbyRoundKeys_a, 14);

	for (intRound = 13; intRound >= 0; intRound = intRound - 1)
	{
		/* inverse shift rows */
		memcpy(arrbyOld, pbyBlock_a, 16);
		for (intR = 1; intR < 4; intR = intR + 1)
		{
			for (intC = 0; intC < 4; intC = intC + 1)
			{
				pbyBlock_a[intR + intC * 4] = arrbyOld[intR + ((intC - intR + 4) % 4) * 4];
			}
		}

		/* inverse sub bytes */
		for (intC = 0; intC < 16; intC = intC + 1)
		{
			pbyBlock_a[intC] = g_arrbyInvSbox[pbyBlock_a[intC]];
		}

		uaesAddRoundKey(pbyBlock_a, pbyRoundKeys_a, intRound);

		/* inverse mix columns, not on the final (round 0) step */
		if (intRound > 0)
		{
			for (intC = 0; intC < 4; intC = intC + 1)
			{
				byA0 = pbyBlock_a[intC * 4];
				byA1 = pbyBlock_a[intC * 4 + 1];
				byA2 = pbyBlock_a[intC * 4 + 2];
				byA3 = pbyBlock_a[intC * 4 + 3];
				pbyBlock_a[intC * 4] = (uint8_t)(uaesMul(byA0, 14) ^ uaesMul(byA1, 11) ^ uaesMul(byA2, 13) ^ uaesMul(byA3, 9));
				pbyBlock_a[intC * 4 + 1] = (uint8_t)(uaesMul(byA0, 9) ^ uaesMul(byA1, 14) ^ uaesMul(byA2, 11) ^ uaesMul(byA3, 13));
				pbyBlock_a[intC * 4 + 2] = (uint8_t)(uaesMul(byA0, 13) ^ uaesMul(byA1, 9) ^ uaesMul(byA2, 14) ^ uaesMul(byA3, 11));
				pbyBlock_a[intC * 4 + 3] = (uint8_t)(uaesMul(byA0, 11) ^ uaesMul(byA1, 13) ^ uaesMul(byA2, 9) ^ uaesMul(byA3, 14));
			}
		}
	}
}

static void uaesEncryptBlock(const uint8_t *pbyRoundKeys_a, uint8_t *pbyBlock_a)
{
	uint8_t arrbyOld[16];
	int intRound;
	int intR;
	int intC;
	uint8_t byA0;
	uint8_t byA1;
	uint8_t byA2;
	uint8_t byA3;

	uaesAddRoundKey(pbyBlock_a, pbyRoundKeys_a, 0);

	for (intRound = 1; intRound <= 14; intRound = intRound + 1)
	{
		/* sub bytes */
		for (intC = 0; intC < 16; intC = intC + 1)
		{
			pbyBlock_a[intC] = g_arrbySbox[pbyBlock_a[intC]];
		}

		/* shift rows */
		memcpy(arrbyOld, pbyBlock_a, 16);
		for (intR = 1; intR < 4; intR = intR + 1)
		{
			for (intC = 0; intC < 4; intC = intC + 1)
			{
				pbyBlock_a[intR + intC * 4] = arrbyOld[intR + ((intC + intR) % 4) * 4];
			}
		}

		/* mix columns, not on the last round */
		if (intRound < 14)
		{
			for (intC = 0; intC < 4; intC = intC + 1)
			{
				byA0 = pbyBlock_a[intC * 4];
				byA1 = pbyBlock_a[intC * 4 + 1];
				byA2 = pbyBlock_a[intC * 4 + 2];
				byA3 = pbyBlock_a[intC * 4 + 3];
				pbyBlock_a[intC * 4] = (uint8_t)(uaesMul(byA0, 2) ^ uaesMul(byA1, 3) ^ byA2 ^ byA3);
				pbyBlock_a[intC * 4 + 1] = (uint8_t)(byA0 ^ uaesMul(byA1, 2) ^ uaesMul(byA2, 3) ^ byA3);
				pbyBlock_a[intC * 4 + 2] = (uint8_t)(byA0 ^ byA1 ^ uaesMul(byA2, 2) ^ uaesMul(byA3, 3));
				pbyBlock_a[intC * 4 + 3] = (uint8_t)(uaesMul(byA0, 3) ^ byA1 ^ byA2 ^ uaesMul(byA3, 2));
			}
		}

		uaesAddRoundKey(pbyBlock_a, pbyRoundKeys_a, intRound);
	}
}

static void uaesExpandKey(const uint8_t *pbyKey_a, uint8_t *pbyRoundKeys_a)
{
	uint8_t arrbyTemp[4];
	uint8_t byT;
	uint8_t byRcon;
	int intWord;
	int intJ;

	memcpy(pbyRoundKeys_a, pbyKey_a, 32);
	byRcon = 0x01;

	for (intWord = 8; intWord < 60; intWord = intWord + 1)
	{
		memcpy(arrbyTemp, pbyRoundKeys_a + (intWord - 1) * 4, 4);

		if (intWord % 8 == 0)
		{
			byT = arrbyTemp[0];
			arrbyTemp[0] = (uint8_t)(g_arrbySbox[arrbyTemp[1]] ^ byRcon);
			arrbyTemp[1] = g_arrbySbox[arrbyTemp[2]];
			arrbyTemp[2] = g_arrbySbox[arrbyTemp[3]];
			arrbyTemp[3] = g_arrbySbox[byT];
			byRcon = uaesMul(byRcon, 2);
		}
		else if (intWord % 8 == 4)
		{
			for (intJ = 0; intJ < 4; intJ = intJ + 1)
			{
				arrbyTemp[intJ] = g_arrbySbox[arrbyTemp[intJ]];
			}
		}

		for (intJ = 0; intJ < 4; intJ = intJ + 1)
		{
			pbyRoundKeys_a[intWord * 4 + intJ] = (uint8_t)(pbyRoundKeys_a[(intWord - 8) * 4 + intJ] ^ arrbyTemp[intJ]);
		}
	}
}

/* uaesRandomBytes - fills a buffer with random bytes for the IV.
 * Windows: rand_s. Elsewhere: /dev/urandom, falling back to rand() seeded from the clock. */
static int uaesRandomBytes(uint8_t *pbyOut_a, size_t intCount_a)
{
	int intResult;
	size_t intI;
#ifdef _WIN32
	unsigned int intR;

	intResult = 1;
	for (intI = 0; intI < intCount_a; intI = intI + 1)
	{
		if (rand_s(&intR) != 0)
		{
			intResult = 0;
		}
		pbyOut_a[intI] = (uint8_t)(intR & 0xFF);
	}
#else
	FILE *pFile;

	intResult = 0;
	pFile = fopen("/dev/urandom", "rb");
	if (pFile != NULL)
	{
		if (fread(pbyOut_a, 1, intCount_a, pFile) == intCount_a)
		{
			intResult = 1;
		}
		fclose(pFile);
	}
	if (intResult == 0)
	{
		srand((unsigned int)time(NULL));
		for (intI = 0; intI < intCount_a; intI = intI + 1)
		{
			pbyOut_a[intI] = (uint8_t)(rand() & 0xFF);
		}
		intResult = 1;
	}
#endif

	return intResult;
}

/* uaesReadFile - reads a whole file into a malloc'd buffer. Returns 1 on success. */
static int uaesReadFile(const char *pstrPath_a, uint8_t **ppbyData_a, size_t *pintLength_a)
{
	int intResult;
	FILE *pFile;
	long intSize;
	uint8_t *pbyData;

	intResult = 0;
	*ppbyData_a = NULL;
	*pintLength_a = 0;

	pFile = fopen(pstrPath_a, "rb");
	if (pFile != NULL)
	{
		if (fseek(pFile, 0, SEEK_END) == 0)
		{
			intSize = ftell(pFile);
			if (intSize >= 0 && fseek(pFile, 0, SEEK_SET) == 0)
			{
				pbyData = (uint8_t *)malloc((size_t)intSize + 1);
				if (pbyData != NULL)
				{
					if (fread(pbyData, 1, (size_t)intSize, pFile) == (size_t)intSize)
					{
						*ppbyData_a = pbyData;
						*pintLength_a = (size_t)intSize;
						intResult = 1;
					}
					else
					{
						free(pbyData);
					}
				}
			}
		}
		fclose(pFile);
	}

	return intResult;
}

/* uaesRomByte - the keyfile region byte an address (16-bit little-endian, mod the region) points at. */
static uint8_t uaesRomByte(const uaesRom *pRom_a, const uint8_t *pbyAddress_a)
{
	size_t intPos;

	intPos = ((size_t)pbyAddress_a[0] | ((size_t)pbyAddress_a[1] << 8)) % pRom_a->intLength;

	return pRom_a->pbyData[pRom_a->intStart + intPos];
}

/* uaesRomFindAddress - picks, at random, one of the addresses whose keyfile byte is byValue_a
 * (byValue_a .. byMax_a inclusive when a range is wanted) and writes it as 2 bytes. Returns the
 * byte actually selected, or -1 if no address in the 16-bit space holds such a value. */
static int uaesRomFindAddress(const uaesRom *pRom_a, int intMin_a, int intMax_a, uint8_t *pbyAddress_a)
{
	int intResult;
	size_t intSpace;
	size_t intCount;
	size_t intA;
	size_t intPick;
	uint8_t arrbyRand[4];
	uint8_t byValue;

	intResult = -1;
	intSpace = (pRom_a->intLength < 65536) ? pRom_a->intLength : 65536;

	intCount = 0;
	for (intA = 0; intA < intSpace; intA = intA + 1)
	{
		byValue = pRom_a->pbyData[pRom_a->intStart + intA];
		if (byValue >= intMin_a && byValue <= intMax_a)
		{
			intCount = intCount + 1;
		}
	}

	if (intCount > 0 && uaesRandomBytes(arrbyRand, 4))
	{
		intPick = ((size_t)arrbyRand[0] | ((size_t)arrbyRand[1] << 8) | ((size_t)arrbyRand[2] << 16) | ((size_t)arrbyRand[3] << 24)) % intCount;
		for (intA = 0; intA < intSpace; intA = intA + 1)
		{
			byValue = pRom_a->pbyData[pRom_a->intStart + intA];
			if (byValue >= intMin_a && byValue <= intMax_a)
			{
				if (intPick == 0 && intResult < 0)
				{
					pbyAddress_a[0] = (uint8_t)(intA & 0xFF);
					pbyAddress_a[1] = (uint8_t)((intA >> 8) & 0xFF);
					intResult = byValue;
				}
				intPick = intPick - 1;
			}
		}
	}

	return intResult;
}

/* uaesRomIv - the IV from 16 positions in the keyfile region: IV byte i is the region byte at
 * position i (a 16-bit little-endian address taken mod the region length). pbyAddresses_a is
 * the 32-byte header as written to, or read from, the output. */
static void uaesRomIv(const uaesRom *pRom_a, const uint8_t *pbyAddresses_a, uint8_t *pbyIv_a)
{
	size_t intI;
	size_t intPos;

	for (intI = 0; intI < UAES_BLOCK_BYTES; intI = intI + 1)
	{
		intPos = ((size_t)pbyAddresses_a[intI * 2] | ((size_t)pbyAddresses_a[intI * 2 + 1] << 8)) % pRom_a->intLength;
		pbyIv_a[intI] = pRom_a->pbyData[pRom_a->intStart + intPos];
	}
}

/* uaesRomRoundKeys - fills 240 bytes of round keys for block intBlock_a, taken round-robin from
 * the keyfile's middle region: byte n of the key stream is region[(start + n) mod length], where
 * the stream runs 240 bytes per block with no gaps and start comes from the indirected offset. */
static void uaesRomRoundKeys(const uaesRom *pRom_a, size_t intStart_a, size_t intBlock_a, uint8_t *pbyRoundKeys_a)
{
	size_t intI;
	size_t intPos;

	for (intI = 0; intI < UAES_ROUNDKEY_BYTES; intI = intI + 1)
	{
		intPos = (intStart_a + intBlock_a * UAES_ROUNDKEY_BYTES + intI) % pRom_a->intLength;
		pbyRoundKeys_a[intI] = pRom_a->pbyData[pRom_a->intStart + intPos];
	}
}

/* uaesRomSetup - the middle 80% of the file: skip the first 10%, use the next 80%. */
static int uaesRomSetup(const uint8_t *pbyData_a, size_t intLength_a, uaesRom *pRom_a)
{
	int intResult;

	intResult = 0;
	pRom_a->pbyData = pbyData_a;
	pRom_a->intStart = intLength_a / 10;
	pRom_a->intLength = (intLength_a * 8) / 10;
	if (pRom_a->intLength > 0)
	{
		intResult = 1;
	}

	return intResult;
}

/* uaesRomStart - the round-key start from the two offset addresses: a 16-bit value read through
 * the keyfile, scaled across the region so the whole region is reachable whatever its size. */
static size_t uaesRomStart(const uaesRom *pRom_a, const uint8_t *pbyHeader_a)
{
	size_t intValue;

	intValue = (size_t)uaesRomByte(pRom_a, pbyHeader_a) | ((size_t)uaesRomByte(pRom_a, pbyHeader_a + 2) << 8);

	return (size_t)(((uint64_t)intValue * (uint64_t)pRom_a->intLength) / 65536u);
}

/* uaesSha256 - SHA-256 of a buffer (FIPS 180-4), used to turn the -aes password into 32 bytes. */
static void uaesSha256(const uint8_t *pbyData_a, size_t intLength_a, uint8_t *pbyOut_a)
{
	static const uint32_t arrK[64] =
	{
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	};
	uint32_t arrH[8];
	uint32_t arrW[64];
	uint8_t *pbyMsg;
	size_t intPadded;
	size_t intChunk;
	uint64_t intBits;
	int intI;
	uint32_t intA;
	uint32_t intB;
	uint32_t intC;
	uint32_t intD;
	uint32_t intE;
	uint32_t intF;
	uint32_t intG;
	uint32_t intH;
	uint32_t intS0;
	uint32_t intS1;
	uint32_t intT1;
	uint32_t intT2;

	arrH[0] = 0x6a09e667; arrH[1] = 0xbb67ae85; arrH[2] = 0x3c6ef372; arrH[3] = 0xa54ff53a;
	arrH[4] = 0x510e527f; arrH[5] = 0x9b05688c; arrH[6] = 0x1f83d9ab; arrH[7] = 0x5be0cd19;

	intPadded = ((intLength_a + 9 + 63) / 64) * 64;
	pbyMsg = (uint8_t *)calloc(intPadded, 1);
	if (pbyMsg != NULL)
	{
		memcpy(pbyMsg, pbyData_a, intLength_a);
		pbyMsg[intLength_a] = 0x80;
		intBits = (uint64_t)intLength_a * 8;
		for (intI = 0; intI < 8; intI = intI + 1)
		{
			pbyMsg[intPadded - 1 - intI] = (uint8_t)(intBits >> (8 * intI));
		}

		for (intChunk = 0; intChunk < intPadded; intChunk = intChunk + 64)
		{
			for (intI = 0; intI < 16; intI = intI + 1)
			{
				arrW[intI] = ((uint32_t)pbyMsg[intChunk + intI * 4] << 24) | ((uint32_t)pbyMsg[intChunk + intI * 4 + 1] << 16)
					| ((uint32_t)pbyMsg[intChunk + intI * 4 + 2] << 8) | (uint32_t)pbyMsg[intChunk + intI * 4 + 3];
			}
			for (intI = 16; intI < 64; intI = intI + 1)
			{
				intS0 = uaesRotr32(arrW[intI - 15], 7) ^ uaesRotr32(arrW[intI - 15], 18) ^ (arrW[intI - 15] >> 3);
				intS1 = uaesRotr32(arrW[intI - 2], 17) ^ uaesRotr32(arrW[intI - 2], 19) ^ (arrW[intI - 2] >> 10);
				arrW[intI] = arrW[intI - 16] + intS0 + arrW[intI - 7] + intS1;
			}

			intA = arrH[0]; intB = arrH[1]; intC = arrH[2]; intD = arrH[3];
			intE = arrH[4]; intF = arrH[5]; intG = arrH[6]; intH = arrH[7];

			for (intI = 0; intI < 64; intI = intI + 1)
			{
				intS1 = uaesRotr32(intE, 6) ^ uaesRotr32(intE, 11) ^ uaesRotr32(intE, 25);
				intT1 = intH + intS1 + ((intE & intF) ^ (~intE & intG)) + arrK[intI] + arrW[intI];
				intS0 = uaesRotr32(intA, 2) ^ uaesRotr32(intA, 13) ^ uaesRotr32(intA, 22);
				intT2 = intS0 + ((intA & intB) ^ (intA & intC) ^ (intB & intC));
				intH = intG; intG = intF; intF = intE; intE = intD + intT1;
				intD = intC; intC = intB; intB = intA; intA = intT1 + intT2;
			}

			arrH[0] += intA; arrH[1] += intB; arrH[2] += intC; arrH[3] += intD;
			arrH[4] += intE; arrH[5] += intF; arrH[6] += intG; arrH[7] += intH;
		}
		free(pbyMsg);
	}

	for (intI = 0; intI < 8; intI = intI + 1)
	{
		pbyOut_a[intI * 4] = (uint8_t)(arrH[intI] >> 24);
		pbyOut_a[intI * 4 + 1] = (uint8_t)(arrH[intI] >> 16);
		pbyOut_a[intI * 4 + 2] = (uint8_t)(arrH[intI] >> 8);
		pbyOut_a[intI * 4 + 3] = (uint8_t)(arrH[intI]);
	}
}

/* uaesWriteFile - writes a buffer to a file. Returns 1 on success. */
static int uaesWriteFile(const char *pstrPath_a, const uint8_t *pbyData_a, size_t intLength_a)
{
	int intResult;
	FILE *pFile;

	intResult = 0;
	pFile = fopen(pstrPath_a, "wb");
	if (pFile != NULL)
	{
		if (fwrite(pbyData_a, 1, intLength_a, pFile) == intLength_a)
		{
			intResult = 1;
		}
		fclose(pFile);
	}

	return intResult;
}

#endif

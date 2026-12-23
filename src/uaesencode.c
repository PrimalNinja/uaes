/* uaesencode.c - encrypt a file with AES-256-CBC, keyed either the standard way or from a keyfile.
 *
 *   uaesencode -aes <password> <infile> <outfile>
 *       key = SHA-256(password), standard AES-256 key schedule
 *       output: 16 random IV bytes, then the CBC ciphertext with PKCS#7 padding
 *
 *   uaesencode -uaes <keyfile> <infile> <outfile>
 *       UNSIGNAL AES. Round keys taken round-robin from the middle 80% of keyfile (first and
 *       last 10% skipped), 240 bytes per block, no key schedule, starting at an indirected
 *       offset. The file is laid out as an UNSIGNAL file with AES-CBC in the data slot:
 *       [OFFlo][OFFhi][PFX][SFX] [prefix] [16 IV addresses] [ciphertext] [suffix]
 *       Every header field is an address into the keyfile, never a value.
 *
 * No arguments prints this help. Exit code 0 on success, 1 on error.
 *
 * Build (MinGW):  gcc -O2 -o uaesencode.exe uaesencode.c
 * Build (MSVC):   cl /O2 uaesencode.c
 */

#include <time.h>
#include "uaescommon.h"

static void printHelp(void)
{
	printf("uaesencode - AES-256-CBC file encryption, standard or KEYFILE-keyed (UNSIGNAL AES)\n\n");
	printf("  uaesencode -aes <password> <infile> <outfile>\n");
	printf("      standard AES-256: key = SHA-256(password), FIPS-197 key schedule\n");
	printf("      output is 16 random IV bytes followed by the ciphertext (PKCS#7 padded)\n\n");
	printf("  uaesencode -uaes <keyfile> <infile> <outfile>\n");
	printf("      UNSIGNAL AES, BYOK keying: round keys read round-robin from the middle 80%% of\n");
	printf("      keyfile (first and last 10%% skipped), 240 bytes per block, no key schedule,\n");
	printf("      starting at an indirected offset. Layout, every field an address into keyfile:\n");
	printf("      [OFFlo][OFFhi][PFX][SFX] [prefix] [16 IV addresses] [ciphertext] [suffix]\n\n");
	printf("  Decrypt with uaesdecode using the same option and password or keyfile.\n");
}

int main(int intArgc_a, char **ppstrArgv_a)
{
	int intResult;
	int intModeAes;
	uint8_t *pbyIn;
	size_t intInLength;
	uint8_t *pbyRom;
	size_t intRomLength;
	uaesRom objRom;
	uint8_t arrbyKey[32];
	uint8_t arrbyRoundKeys[UAES_ROUNDKEY_BYTES];
	uint8_t arrbyIv[UAES_BLOCK_BYTES];
	uint8_t *pbyOut;
	size_t intPadded;
	size_t intBlocks;
	size_t intBlock;
	size_t intI;
	uint8_t byPad;
	uint8_t *pbyPrev;
	uint8_t *pbyCur;
	uint8_t *pbyCipher;
	size_t intPrefix;
	size_t intSuffix;
	size_t intStart;
	size_t intTotal;
	int intOk;

	intResult = 1;
	intModeAes = -1;
	pbyIn = NULL;
	pbyRom = NULL;
	pbyOut = NULL;
	intPrefix = 0;
	intSuffix = 0;
	intStart = 0;
	memset(&objRom, 0, sizeof(objRom));
	(void)uaesDecryptBlock;

	if (intArgc_a == 5 && strcmp(ppstrArgv_a[1], "-aes") == 0)
	{
		intModeAes = 1;
	}
	else if (intArgc_a == 5 && strcmp(ppstrArgv_a[1], "-uaes") == 0)
	{
		intModeAes = 0;
	}

	if (intModeAes < 0)
	{
		printHelp();
	}
	else
	{
		uaesBuildTables();

		if (!uaesReadFile(ppstrArgv_a[3], &pbyIn, &intInLength))
		{
			fprintf(stderr, "uaesencode: cannot read %s\n", ppstrArgv_a[3]);
		}
		else if (intModeAes == 0 && !uaesReadFile(ppstrArgv_a[2], &pbyRom, &intRomLength))
		{
			fprintf(stderr, "uaesencode: cannot read KEYFILE %s\n", ppstrArgv_a[2]);
		}
		else if (intModeAes == 0 && !uaesRomSetup(pbyRom, intRomLength, &objRom))
		{
			fprintf(stderr, "uaesencode: KEYFILE %s is too small (middle 80%% is empty)\n", ppstrArgv_a[2]);
		}
		else
		{
			/* PKCS#7: always add 1 to 16 bytes of padding */
			byPad = (uint8_t)(UAES_BLOCK_BYTES - (intInLength % UAES_BLOCK_BYTES));
			intPadded = intInLength + byPad;
			intBlocks = intPadded / UAES_BLOCK_BYTES;

			if (intModeAes == 1)
			{
				/* [IV][ciphertext] */
				intTotal = UAES_BLOCK_BYTES + intPadded;
				pbyOut = (uint8_t *)malloc(intTotal);
				intOk = (pbyOut != NULL) && uaesRandomBytes(arrbyIv, UAES_BLOCK_BYTES);
				if (intOk)
				{
					memcpy(pbyOut, arrbyIv, UAES_BLOCK_BYTES);
					pbyCipher = pbyOut + UAES_BLOCK_BYTES;
					uaesSha256((const uint8_t *)ppstrArgv_a[2], strlen(ppstrArgv_a[2]), arrbyKey);
					uaesExpandKey(arrbyKey, arrbyRoundKeys);
				}
				else
				{
					pbyCipher = NULL;
					fprintf(stderr, "uaesencode: out of memory or no random source\n");
				}
			}
			else
			{
				/* UNSIGNAL layout: header of 4 addresses, then prefix, IV addresses, ciphertext, suffix.
				   The header addresses are chosen so the keyfile bytes they point at are the wanted
				   values: any 16-bit start offset, and prefix / suffix lengths of 10 to 255. */
				pbyOut = (uint8_t *)malloc(UAES_ZHEADER_BYTES + 255 + UAES_IVADDR_BYTES + intPadded + 255);
				intOk = (pbyOut != NULL);
				if (intOk)
				{
					intOk = uaesRomFindAddress(&objRom, 0, 255, pbyOut) >= 0
						&& uaesRomFindAddress(&objRom, 0, 255, pbyOut + 2) >= 0
						&& uaesRomFindAddress(&objRom, UAES_PAD_MIN, 255, pbyOut + 4) >= 0
						&& uaesRomFindAddress(&objRom, UAES_PAD_MIN, 255, pbyOut + 6) >= 0;
					if (!intOk)
					{
						fprintf(stderr, "uaesencode: KEYFILE %s has no byte of value 10..255 in its addressable region\n", ppstrArgv_a[2]);
					}
				}
				else
				{
					fprintf(stderr, "uaesencode: out of memory\n");
				}

				if (intOk)
				{
					intStart = uaesRomStart(&objRom, pbyOut);
					intPrefix = uaesRomByte(&objRom, pbyOut + 4);
					intSuffix = uaesRomByte(&objRom, pbyOut + 6);
					intTotal = UAES_ZHEADER_BYTES + intPrefix + UAES_IVADDR_BYTES + intPadded + intSuffix;

					/* random prefix, random IV addresses, random suffix */
					intOk = uaesRandomBytes(pbyOut + UAES_ZHEADER_BYTES, intPrefix)
						&& uaesRandomBytes(pbyOut + UAES_ZHEADER_BYTES + intPrefix, UAES_IVADDR_BYTES)
						&& uaesRandomBytes(pbyOut + intTotal - intSuffix, intSuffix);
					if (!intOk)
					{
						fprintf(stderr, "uaesencode: no random source\n");
					}
				}

				if (intOk)
				{
					uaesRomIv(&objRom, pbyOut + UAES_ZHEADER_BYTES + intPrefix, arrbyIv);
					pbyCipher = pbyOut + UAES_ZHEADER_BYTES + intPrefix + UAES_IVADDR_BYTES;
				}
				else
				{
					pbyCipher = NULL;
					intTotal = 0;
				}
			}

			if (pbyCipher != NULL)
			{
				memcpy(pbyCipher, pbyIn, intInLength);
				for (intI = 0; intI < byPad; intI = intI + 1)
				{
					pbyCipher[intInLength + intI] = byPad;
				}

				/* CBC: XOR with the previous ciphertext block (the IV for block 0), then encrypt */
				pbyPrev = arrbyIv;
				for (intBlock = 0; intBlock < intBlocks; intBlock = intBlock + 1)
				{
					pbyCur = pbyCipher + UAES_BLOCK_BYTES * intBlock;
					for (intI = 0; intI < UAES_BLOCK_BYTES; intI = intI + 1)
					{
						pbyCur[intI] = (uint8_t)(pbyCur[intI] ^ pbyPrev[intI]);
					}
					if (intModeAes == 0)
					{
						uaesRomRoundKeys(&objRom, intStart, intBlock, arrbyRoundKeys);
					}
					uaesEncryptBlock(arrbyRoundKeys, pbyCur);
					pbyPrev = pbyCur;
				}

				if (!uaesWriteFile(ppstrArgv_a[4], pbyOut, intTotal))
				{
					fprintf(stderr, "uaesencode: cannot write %s\n", ppstrArgv_a[4]);
				}
				else
				{
					printf("%s: %lu bytes -> %s: %lu bytes (%s)\n", ppstrArgv_a[3], (unsigned long)intInLength,
						ppstrArgv_a[4], (unsigned long)intTotal, intModeAes ? "aes" : "uaes");
					intResult = 0;
				}
			}
		}
	}

	free(pbyIn);
	free(pbyRom);
	free(pbyOut);

	return intResult;
}

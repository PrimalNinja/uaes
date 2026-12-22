/* zaesencode.c - encrypt a file with AES-256-CBC, keyed either the standard way or from a keyfile.
 *
 *   zaesencode -aes <password> <infile> <outfile>
 *       key = SHA-256(password), standard AES-256 key schedule
 *
 *   zaesencode -zaes <keyfile> <infile> <outfile>
 *       round keys taken round-robin from the middle 50% of keyfile (first and last quarter
 *       skipped), 240 bytes per block, no key schedule
 *
 * Output, -aes: 16 random IV bytes, then the CBC ciphertext with PKCS#7 padding.
 * Output, -zaes: 16 two-byte addresses into the keyfile's middle 50% (32 bytes), then the
 * ciphertext; the IV is the keyfile byte at each address and is not written.
 * No arguments prints this help. Exit code 0 on success, 1 on error.
 *
 * Build (MinGW):  gcc -O2 -o zaesencode.exe zaesencode.c
 * Build (MSVC):   cl /O2 zaesencode.c
 */

#include <time.h>
#include "zaescommon.h"

static void printHelp(void)
{
	printf("zaesencode - AES-256-CBC file encryption, standard or KEYFILE-keyed\n\n");
	printf("  zaesencode -aes <password> <infile> <outfile>\n");
	printf("      standard AES-256: key = SHA-256(password), FIPS-197 key schedule\n\n");
	printf("  zaesencode -zaes <keyfile> <infile> <outfile>\n");
	printf("      BYOK keying: round keys read round-robin from the middle 50%% of keyfile\n");
	printf("      (first and last quarter skipped), 240 bytes per block, no key schedule\n\n");
	printf("  -aes output is 16 random IV bytes followed by the ciphertext (PKCS#7 padded).\n");
	printf("  -zaes output is 16 two-byte addresses into the keyfile (32 bytes) followed by the\n");
	printf("  ciphertext; the IV is the keyfile byte at each address and is never written.\n");
	printf("  Decrypt with zaesdecode using the same option and password or keyfile.\n");
}

int main(int intArgc_a, char **ppstrArgv_a)
{
	int intResult;
	int intModeAes;
	uint8_t *pbyIn;
	size_t intInLength;
	uint8_t *pbyRom;
	size_t intRomLength;
	zaesRom objRom;
	uint8_t arrbyKey[32];
	uint8_t arrbyRoundKeys[ZAES_ROUNDKEY_BYTES];
	uint8_t *pbyOut;
	size_t intPadded;
	size_t intBlocks;
	size_t intBlock;
	size_t intI;
	uint8_t byPad;
	uint8_t *pbyPrev;
	uint8_t *pbyCur;
	size_t intHeader;
	uint8_t arrbyIv[ZAES_BLOCK_BYTES];

	intResult = 1;
	intModeAes = -1;
	pbyIn = NULL;
	pbyRom = NULL;
	pbyOut = NULL;
	memset(&objRom, 0, sizeof(objRom));
	(void)zaesDecryptBlock;

	if (intArgc_a == 5 && strcmp(ppstrArgv_a[1], "-aes") == 0)
	{
		intModeAes = 1;
	}
	else if (intArgc_a == 5 && strcmp(ppstrArgv_a[1], "-zaes") == 0)
	{
		intModeAes = 0;
	}

	if (intModeAes < 0)
	{
		printHelp();
	}
	else
	{
		zaesBuildTables();

		if (!zaesReadFile(ppstrArgv_a[3], &pbyIn, &intInLength))
		{
			fprintf(stderr, "zaesencode: cannot read %s\n", ppstrArgv_a[3]);
		}
		else if (intModeAes == 0 && !zaesReadFile(ppstrArgv_a[2], &pbyRom, &intRomLength))
		{
			fprintf(stderr, "zaesencode: cannot read KEYFILE %s\n", ppstrArgv_a[2]);
		}
		else if (intModeAes == 0 && !zaesRomSetup(pbyRom, intRomLength, &objRom))
		{
			fprintf(stderr, "zaesencode: KEYFILE %s is too small (middle 50%% is empty)\n", ppstrArgv_a[2]);
		}
		else
		{
			/* PKCS#7: always add 1 to 16 bytes of padding */
			byPad = (uint8_t)(ZAES_BLOCK_BYTES - (intInLength % ZAES_BLOCK_BYTES));
			intPadded = intInLength + byPad;
			intBlocks = intPadded / ZAES_BLOCK_BYTES;
			intHeader = (intModeAes == 1) ? ZAES_BLOCK_BYTES : ZAES_ZHEADER_BYTES;
			pbyOut = (uint8_t *)malloc(intHeader + intPadded);

			if (pbyOut == NULL)
			{
				fprintf(stderr, "zaesencode: out of memory\n");
			}
			else if (intModeAes == 1 && !zaesRandomBytes(arrbyIv, ZAES_BLOCK_BYTES))
			{
				fprintf(stderr, "zaesencode: no random source for the IV\n");
			}
			else if (intModeAes == 0 && !zaesRandomBytes(pbyOut, ZAES_ZHEADER_BYTES))
			{
				fprintf(stderr, "zaesencode: no random source for the keyfile addresses\n");
			}
			else
			{
				if (intModeAes == 1)
				{
					/* header is the IV itself */
					memcpy(pbyOut, arrbyIv, ZAES_BLOCK_BYTES);
					zaesSha256((const uint8_t *)ppstrArgv_a[2], strlen(ppstrArgv_a[2]), arrbyKey);
					zaesExpandKey(arrbyKey, arrbyRoundKeys);
				}
				else
				{
					/* header is 16 random addresses into the keyfile region (already in pbyOut);
					   the IV is the keyfile byte at each */
					zaesRomIv(&objRom, pbyOut, arrbyIv);
				}

				memcpy(pbyOut + intHeader, pbyIn, intInLength);
				for (intI = 0; intI < byPad; intI = intI + 1)
				{
					pbyOut[intHeader + intInLength + intI] = byPad;
				}

				/* CBC: XOR with the previous ciphertext block (the IV for block 0), then encrypt */
				pbyPrev = arrbyIv;
				for (intBlock = 0; intBlock < intBlocks; intBlock = intBlock + 1)
				{
					pbyCur = pbyOut + intHeader + ZAES_BLOCK_BYTES * intBlock;
					for (intI = 0; intI < ZAES_BLOCK_BYTES; intI = intI + 1)
					{
						pbyCur[intI] = (uint8_t)(pbyCur[intI] ^ pbyPrev[intI]);
					}
					if (intModeAes == 0)
					{
						zaesRomRoundKeys(&objRom, intBlock, arrbyRoundKeys);
					}
					zaesEncryptBlock(arrbyRoundKeys, pbyCur);
					pbyPrev = pbyCur;
				}

				if (!zaesWriteFile(ppstrArgv_a[4], pbyOut, intHeader + intPadded))
				{
					fprintf(stderr, "zaesencode: cannot write %s\n", ppstrArgv_a[4]);
				}
				else
				{
					printf("%s: %lu bytes -> %s: %lu bytes (%s)\n", ppstrArgv_a[3], (unsigned long)intInLength,
						ppstrArgv_a[4], (unsigned long)(intHeader + intPadded), intModeAes ? "aes" : "zaes");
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

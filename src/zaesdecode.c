/* zaesdecode.c - decrypt a file made by zaesencode.
 *
 *   zaesdecode -aes <password> <infile> <outfile>
 *   zaesdecode -zaes <keyfile> <infile> <outfile>
 *
 * Input, -aes: 16 IV bytes, then CBC ciphertext with PKCS#7 padding.
 * Input, -zaes: a 4-byte little-endian offset into the keyfile's middle 50%, then the
 * ciphertext; the IV is the 16 keyfile bytes at that offset. The same option and the same
 * password or keyfile as used to encode. Bad padding after decryption is reported as an error
 * (wrong key, wrong KEYFILE, wrong option, or a damaged file) and nothing is written.
 * No arguments prints this help. Exit code 0 on success, 1 on error.
 *
 * Build (MinGW):  gcc -O2 -o zaesdecode.exe zaesdecode.c
 * Build (MSVC):   cl /O2 zaesdecode.c
 */

#include <time.h>
#include "zaescommon.h"

static void printHelp(void)
{
	printf("zaesdecode - decrypt a file made by zaesencode\n\n");
	printf("  zaesdecode -aes <password> <infile> <outfile>\n");
	printf("      standard AES-256: key = SHA-256(password), FIPS-197 key schedule\n\n");
	printf("  zaesdecode -zaes <keyfile> <infile> <outfile>\n");
	printf("      BYOK keying: round keys read round-robin from the middle 50%% of keyfile\n");
	printf("      (first and last quarter skipped), 240 bytes per block, no key schedule\n\n");
	printf("  -aes input is 16 IV bytes followed by the ciphertext (PKCS#7 padded).\n");
	printf("  -zaes input is a 4-byte offset into the keyfile followed by the ciphertext; the IV is\n");
	printf("  the 16 keyfile bytes at that offset.\n");
	printf("  Use the same option and password or keyfile as when encoding.\n");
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
	size_t intCipherLength;
	size_t intBlocks;
	size_t intBlock;
	size_t intI;
	uint8_t byPad;
	int intPadOk;
	const uint8_t *pbyPrev;
	const uint8_t *pbyCur;
	uint8_t *pbyPlain;
	size_t intHeader;
	uint8_t arrbyIv[ZAES_BLOCK_BYTES];
	size_t intOffset;

	intResult = 1;
	intModeAes = -1;
	pbyIn = NULL;
	pbyRom = NULL;
	pbyOut = NULL;
	memset(&objRom, 0, sizeof(objRom));
	(void)zaesEncryptBlock;
	(void)zaesRandomBytes;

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
		intHeader = (intModeAes == 1) ? ZAES_BLOCK_BYTES : ZAES_OFFSET_BYTES;

		if (!zaesReadFile(ppstrArgv_a[3], &pbyIn, &intInLength))
		{
			fprintf(stderr, "zaesdecode: cannot read %s\n", ppstrArgv_a[3]);
		}
		else if (intInLength < intHeader + ZAES_BLOCK_BYTES || ((intInLength - intHeader) % ZAES_BLOCK_BYTES) != 0)
		{
			fprintf(stderr, "zaesdecode: %s is not a zaesencode output (length %lu)\n", ppstrArgv_a[3], (unsigned long)intInLength);
		}
		else if (intModeAes == 0 && !zaesReadFile(ppstrArgv_a[2], &pbyRom, &intRomLength))
		{
			fprintf(stderr, "zaesdecode: cannot read KEYFILE %s\n", ppstrArgv_a[2]);
		}
		else if (intModeAes == 0 && !zaesRomSetup(pbyRom, intRomLength, &objRom))
		{
			fprintf(stderr, "zaesdecode: KEYFILE %s is too small (middle 50%% is empty)\n", ppstrArgv_a[2]);
		}
		else
		{
			intCipherLength = intInLength - intHeader;
			intBlocks = intCipherLength / ZAES_BLOCK_BYTES;
			pbyOut = (uint8_t *)malloc(intCipherLength);

			if (pbyOut == NULL)
			{
				fprintf(stderr, "zaesdecode: out of memory\n");
			}
			else
			{
				if (intModeAes == 1)
				{
					memcpy(arrbyIv, pbyIn, ZAES_BLOCK_BYTES);
					zaesSha256((const uint8_t *)ppstrArgv_a[2], strlen(ppstrArgv_a[2]), arrbyKey);
					zaesExpandKey(arrbyKey, arrbyRoundKeys);
				}
				else
				{
					intOffset = ((size_t)pbyIn[0] | ((size_t)pbyIn[1] << 8) | ((size_t)pbyIn[2] << 16) | ((size_t)pbyIn[3] << 24)) % objRom.intLength;
					zaesRomIv(&objRom, intOffset, arrbyIv);
				}

				/* CBC: decrypt, then XOR with the previous ciphertext block (the IV for block 0) */
				pbyPrev = arrbyIv;
				for (intBlock = 0; intBlock < intBlocks; intBlock = intBlock + 1)
				{
					pbyCur = pbyIn + intHeader + ZAES_BLOCK_BYTES * intBlock;
					pbyPlain = pbyOut + ZAES_BLOCK_BYTES * intBlock;
					memcpy(pbyPlain, pbyCur, ZAES_BLOCK_BYTES);
					if (intModeAes == 0)
					{
						zaesRomRoundKeys(&objRom, intBlock, arrbyRoundKeys);
					}
					zaesDecryptBlock(arrbyRoundKeys, pbyPlain);
					for (intI = 0; intI < ZAES_BLOCK_BYTES; intI = intI + 1)
					{
						pbyPlain[intI] = (uint8_t)(pbyPlain[intI] ^ pbyPrev[intI]);
					}
					pbyPrev = pbyCur;
				}

				/* PKCS#7 check */
				byPad = pbyOut[intCipherLength - 1];
				intPadOk = (byPad >= 1 && byPad <= ZAES_BLOCK_BYTES) ? 1 : 0;
				for (intI = 0; intPadOk && intI < byPad; intI = intI + 1)
				{
					if (pbyOut[intCipherLength - 1 - intI] != byPad)
					{
						intPadOk = 0;
					}
				}

				if (!intPadOk)
				{
					fprintf(stderr, "zaesdecode: padding check failed (wrong %s, wrong option, or damaged file)\n", intModeAes ? "password" : "KEYFILE");
				}
				else if (!zaesWriteFile(ppstrArgv_a[4], pbyOut, intCipherLength - byPad))
				{
					fprintf(stderr, "zaesdecode: cannot write %s\n", ppstrArgv_a[4]);
				}
				else
				{
					printf("%s: %lu bytes -> %s: %lu bytes (%s)\n", ppstrArgv_a[3], (unsigned long)intInLength,
						ppstrArgv_a[4], (unsigned long)(intCipherLength - byPad), intModeAes ? "aes" : "zaes");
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

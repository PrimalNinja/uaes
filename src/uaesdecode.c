/* uaesdecode.c - decrypt a file made by uaesencode.
 *
 *   uaesdecode -aes <password> <infile> <outfile>
 *       input: 16 IV bytes, then CBC ciphertext with PKCS#7 padding
 *
 *   uaesdecode -uaes <keyfile> <infile> <outfile>
 *       UNSIGNAL AES input: [OFFlo][OFFhi][PFX][SFX] [prefix] [16 IV addresses] [ciphertext] [suffix]
 *       Every header field is an address into the keyfile's middle 80%; the prefix and suffix
 *       lengths, the round-key start and the IV are all read through the keyfile.
 *
 * The same option and the same password or keyfile as used to encode. Bad padding after
 * decryption is reported as an error (wrong key, wrong KEYFILE, wrong option, or a damaged file)
 * and nothing is written. No arguments prints this help. Exit code 0 on success, 1 on error.
 *
 * Build (MinGW):  gcc -O2 -o uaesdecode.exe uaesdecode.c
 * Build (MSVC):   cl /O2 uaesdecode.c
 */

#include <time.h>
#include "uaescommon.h"

static void printHelp(void)
{
	printf("uaesdecode - decrypt a file made by uaesencode\n\n");
	printf("  uaesdecode -aes <password> <infile> <outfile>\n");
	printf("      standard AES-256: key = SHA-256(password), FIPS-197 key schedule\n");
	printf("      input is 16 IV bytes followed by the ciphertext (PKCS#7 padded)\n\n");
	printf("  uaesdecode -uaes <keyfile> <infile> <outfile>\n");
	printf("      UNSIGNAL AES, BYOK keying: round keys read round-robin from the middle 80%% of\n");
	printf("      keyfile (first and last 10%% skipped), 240 bytes per block, no key schedule,\n");
	printf("      starting at an indirected offset. Layout, every field an address into keyfile:\n");
	printf("      [OFFlo][OFFhi][PFX][SFX] [prefix] [16 IV addresses] [ciphertext] [suffix]\n\n");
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
	uaesRom objRom;
	uint8_t arrbyKey[32];
	uint8_t arrbyRoundKeys[UAES_ROUNDKEY_BYTES];
	uint8_t arrbyIv[UAES_BLOCK_BYTES];
	uint8_t *pbyOut;
	const uint8_t *pbyCipher;
	size_t intCipherLength;
	size_t intBlocks;
	size_t intBlock;
	size_t intI;
	uint8_t byPad;
	int intPadOk;
	const uint8_t *pbyPrev;
	const uint8_t *pbyCur;
	uint8_t *pbyPlain;
	size_t intPrefix;
	size_t intSuffix;
	size_t intStart;
	size_t intFixed;
	int intLayoutOk;

	intResult = 1;
	intModeAes = -1;
	pbyIn = NULL;
	pbyRom = NULL;
	pbyOut = NULL;
	pbyCipher = NULL;
	intCipherLength = 0;
	intStart = 0;
	memset(&objRom, 0, sizeof(objRom));
	(void)uaesEncryptBlock;
	(void)uaesRandomBytes;
	(void)uaesRomFindAddress;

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
			fprintf(stderr, "uaesdecode: cannot read %s\n", ppstrArgv_a[3]);
		}
		else if (intModeAes == 0 && !uaesReadFile(ppstrArgv_a[2], &pbyRom, &intRomLength))
		{
			fprintf(stderr, "uaesdecode: cannot read KEYFILE %s\n", ppstrArgv_a[2]);
		}
		else if (intModeAes == 0 && !uaesRomSetup(pbyRom, intRomLength, &objRom))
		{
			fprintf(stderr, "uaesdecode: KEYFILE %s is too small (middle 80%% is empty)\n", ppstrArgv_a[2]);
		}
		else
		{
			/* work out where the ciphertext is and how long it is */
			intLayoutOk = 0;
			if (intModeAes == 1)
			{
				if (intInLength >= 2 * UAES_BLOCK_BYTES && (intInLength % UAES_BLOCK_BYTES) == 0)
				{
					memcpy(arrbyIv, pbyIn, UAES_BLOCK_BYTES);
					pbyCipher = pbyIn + UAES_BLOCK_BYTES;
					intCipherLength = intInLength - UAES_BLOCK_BYTES;
					uaesSha256((const uint8_t *)ppstrArgv_a[2], strlen(ppstrArgv_a[2]), arrbyKey);
					uaesExpandKey(arrbyKey, arrbyRoundKeys);
					intLayoutOk = 1;
				}
			}
			else if (intInLength >= UAES_ZHEADER_BYTES)
			{
				intStart = uaesRomStart(&objRom, pbyIn);
				intPrefix = uaesRomByte(&objRom, pbyIn + 4);
				intSuffix = uaesRomByte(&objRom, pbyIn + 6);
				intFixed = UAES_ZHEADER_BYTES + intPrefix + UAES_IVADDR_BYTES + intSuffix;
				if (intPrefix >= UAES_PAD_MIN && intSuffix >= UAES_PAD_MIN
					&& intInLength >= intFixed + UAES_BLOCK_BYTES
					&& ((intInLength - intFixed) % UAES_BLOCK_BYTES) == 0)
				{
					uaesRomIv(&objRom, pbyIn + UAES_ZHEADER_BYTES + intPrefix, arrbyIv);
					pbyCipher = pbyIn + UAES_ZHEADER_BYTES + intPrefix + UAES_IVADDR_BYTES;
					intCipherLength = intInLength - intFixed;
					intLayoutOk = 1;
				}
			}

			if (!intLayoutOk)
			{
				fprintf(stderr, "uaesdecode: %s does not read as a uaesencode %s file with this %s (length %lu)\n",
					ppstrArgv_a[3], intModeAes ? "-aes" : "-uaes", intModeAes ? "password" : "KEYFILE", (unsigned long)intInLength);
			}
			else
			{
				intBlocks = intCipherLength / UAES_BLOCK_BYTES;
				pbyOut = (uint8_t *)malloc(intCipherLength);

				if (pbyOut == NULL)
				{
					fprintf(stderr, "uaesdecode: out of memory\n");
				}
				else
				{
					/* CBC: decrypt, then XOR with the previous ciphertext block (the IV for block 0) */
					pbyPrev = arrbyIv;
					for (intBlock = 0; intBlock < intBlocks; intBlock = intBlock + 1)
					{
						pbyCur = pbyCipher + UAES_BLOCK_BYTES * intBlock;
						pbyPlain = pbyOut + UAES_BLOCK_BYTES * intBlock;
						memcpy(pbyPlain, pbyCur, UAES_BLOCK_BYTES);
						if (intModeAes == 0)
						{
							uaesRomRoundKeys(&objRom, intStart, intBlock, arrbyRoundKeys);
						}
						uaesDecryptBlock(arrbyRoundKeys, pbyPlain);
						for (intI = 0; intI < UAES_BLOCK_BYTES; intI = intI + 1)
						{
							pbyPlain[intI] = (uint8_t)(pbyPlain[intI] ^ pbyPrev[intI]);
						}
						pbyPrev = pbyCur;
					}

					/* PKCS#7 check */
					byPad = pbyOut[intCipherLength - 1];
					intPadOk = (byPad >= 1 && byPad <= UAES_BLOCK_BYTES) ? 1 : 0;
					for (intI = 0; intPadOk && intI < byPad; intI = intI + 1)
					{
						if (pbyOut[intCipherLength - 1 - intI] != byPad)
						{
							intPadOk = 0;
						}
					}

					if (!intPadOk)
					{
						fprintf(stderr, "uaesdecode: padding check failed (wrong %s, wrong option, or damaged file)\n", intModeAes ? "password" : "KEYFILE");
					}
					else if (!uaesWriteFile(ppstrArgv_a[4], pbyOut, intCipherLength - byPad))
					{
						fprintf(stderr, "uaesdecode: cannot write %s\n", ppstrArgv_a[4]);
					}
					else
					{
						printf("%s: %lu bytes -> %s: %lu bytes (%s)\n", ppstrArgv_a[3], (unsigned long)intInLength,
							ppstrArgv_a[4], (unsigned long)(intCipherLength - byPad), intModeAes ? "aes" : "uaes");
						intResult = 0;
					}
				}
			}
		}
	}

	free(pbyIn);
	free(pbyRom);
	free(pbyOut);

	return intResult;
}

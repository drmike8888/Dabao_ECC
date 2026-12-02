#ifndef SHA3_H
#define SHA3_H


#include "../modfunc/modfunc.h"
#include "../daric-sdk/auth.h"

/* copied directly from daric_sdk  */

typedef struct
{
    union
    {                    // state:
        uint8_t  b[200]; // 8-bit bytes
        uint32_t q[50];  // 64-bit words
    } st;
    int pt, rsiz, mdlen; // these don't overflow
} sha3_ctx_t;

void sha3(const uint8_t *in, uint32_t inlen, uint8_t *md, uint32_t mdlen);
void KTsha3(const unsigned char *input, uint32_t inputByteLen,
                   unsigned char *output, uint32_t outputByteLen,
	    const unsigned char *customization, uint32_t customByteLen);

#endif

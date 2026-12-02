/**************************************************************************
 *                                                                        *
 *   Copy Sha3 hash from daric-sdk.                                       *
 *                                                                        *
 *              Author = Mike Rosing                                      *
 *               Date = 28 Nov. 2026                                      *
 *                                                                        *
 *************************************************************************/

#include "sha3.h"
#include <string.h>

static const uint32_t SHA256_H[8] = { 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };

static const uint32_t SHA256_K[]
    = { 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74,
        0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d,
        0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e,
        0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

static const uint32_t SHA512_H[] = { 0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b, 0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
                                     0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f, 0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179 };

static const uint32_t SHA512_K[]
    = { 0x428A2F98, 0xD728AE22, 0x71374491, 0x23EF65CD, 0xB5C0FBCF, 0xEC4D3B2F, 0xE9B5DBA5, 0x8189DBBC, 0x3956C25B, 0xF348B538, 0x59F111F1, 0xB605D019, 0x923F82A4, 0xAF194F9B,
        0xAB1C5ED5, 0xDA6D8118, 0xD807AA98, 0xA3030242, 0x12835B01, 0x45706FBE, 0x243185BE, 0x4EE4B28C, 0x550C7DC3, 0xD5FFB4E2, 0x72BE5D74, 0xF27B896F, 0x80DEB1FE, 0x3B1696B1,
        0x9BDC06A7, 0x25C71235, 0xC19BF174, 0xCF692694, 0xE49B69C1, 0x9EF14AD2, 0xEFBE4786, 0x384F25E3, 0x0FC19DC6, 0x8B8CD5B5, 0x240CA1CC, 0x77AC9C65, 0x2DE92C6F, 0x592B0275,
        0x4A7484AA, 0x6EA6E483, 0x5CB0A9DC, 0xBD41FBD4, 0x76F988DA, 0x831153B5, 0x983E5152, 0xEE66DFAB, 0xA831C66D, 0x2DB43210, 0xB00327C8, 0x98FB213F, 0xBF597FC7, 0xBEEF0EE4,
        0xC6E00BF3, 0x3DA88FC2, 0xD5A79147, 0x930AA725, 0x06CA6351, 0xE003826F, 0x14292967, 0x0A0E6E70, 0x27B70A85, 0x46D22FFC, 0x2E1B2138, 0x5C26C926, 0x4D2C6DFC, 0x5AC42AED,
        0x53380D13, 0x9D95B3DF, 0x650A7354, 0x8BAF63DE, 0x766A0ABB, 0x3C77B2A8, 0x81C2C92E, 0x47EDAEE6, 0x92722C85, 0x1482353B, 0xA2BFE8A1, 0x4CF10364, 0xA81A664B, 0xBC423001,
        0xC24B8B70, 0xD0F89791, 0xC76C51A3, 0x0654BE30, 0xD192E819, 0xD6EF5218, 0xD6990624, 0x5565A910, 0xF40E3585, 0x5771202A, 0x106AA070, 0x32BBD1B8, 0x19A4C116, 0xB8D2D0C8,
        0x1E376C08, 0x5141AB53, 0x2748774C, 0xDF8EEB99, 0x34B0BCB5, 0xE19B48A8, 0x391C0CB3, 0xC5C95A63, 0x4ED8AA4A, 0xE3418ACB, 0x5B9CCA4F, 0x7763E373, 0x682E6FF3, 0xD6B2B8A3,
        0x748F82EE, 0x5DEFB2FC, 0x78A5636F, 0x43172F60, 0x84C87814, 0xA1F0AB72, 0x8CC70208, 0x1A6439EC, 0x90BEFFFA, 0x23631E28, 0xA4506CEB, 0xDE82BDE9, 0xBEF9A3F7, 0xB2C67915,
        0xC67178F2, 0xE372532B, 0xCA273ECE, 0xEA26619C, 0xD186B8C7, 0x21C0C207, 0xEADA7DD6, 0xCDE0EB1E, 0xF57D4F7F, 0xEE6ED178, 0x06F067AA, 0x72176FBA, 0x0A637DC5, 0xA2C898A6,
        0x113F9804, 0xBEF90DAE, 0x1B710B35, 0x131C471B, 0x28DB77F5, 0x23047D84, 0x32CAAB7B, 0x40C72493, 0x3C9EBE0A, 0x15C9BEBC, 0x431D67C4, 0x9C100D4C, 0x4CC5D4BE, 0xCB3E42B6,
        0x597F299C, 0xFC657E2A, 0x5FCB6FAB, 0x3AD6FAEC, 0x6C44198C, 0x4A475817 };

static const uint32_t BLK2S_H[] = { 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };

/* 0x6B08E647 = 0x6A09E667 ^ 0x01010020  -- 01(depth)  01(fanout)  00(keyLen) 20(digest_length) */
/* static const uint32_t BLK2S_EX[] = { 0x6B08E647 /\*0x6A09E667*\/, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 }; */

static const uint32_t BLK2B_H[] = { 0x6A09E667, 0xF3BCC908, 0xBB67AE85, 0x84CAA73B, 0x3C6EF372, 0xFE94F82B, 0xA54FF53A, 0x5F1D36F1,
                                    0x510E527F, 0xADE682D1, 0x9B05688C, 0x2B3E6C1F, 0x1F83D9AB, 0xFB41BD6B, 0x5BE0CD19, 0x137E2179 };

/* 0x0x6a09e667f3bcc908 ^  0000000001010040 = 6A09E667F2BDC948 */
/* static const uint32_t BLK2B_EX[] = { */
/*     /\* U64 Little-endian format input, the algorithm core expects data 0x6A09E667F2bDC948 *\/ */
/*     0xF2bDC948, 0x6A09E667, 0x84CAA73B, 0xBB67AE85, 0xFE94F82B, 0x3C6EF372, 0x5F1D36F1, 0xA54FF53A, */
/*     0xADE682D1, 0x510E527F, 0x2B3E6C1F, 0x9B05688C, 0xFB41BD6B, 0x1F83D9AB, 0x137E2179, 0x5BE0CD19 */
/* }; */

static const uint32_t BLK2_X[] = { 0x01234567, 0x89ABCDEF, 0xEA489FD6, 0x1C02B753, 0xB8C052FD, 0xAE367194, 0x7931DCBE, 0x265A40F8, 0x905724AF, 0xE1BC683D,
                                   0x2C6A0B83, 0x4D75FE19, 0xC51FED4A, 0x0763928B, 0xDB7EC139, 0x50F4862A, 0x6FE9B308, 0xC2D714A5, 0xA2847615, 0xFB9E3CD0 };

static const uint32_t BLK3_H[] = { 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19 };

static const uint32_t BLK3_X[]
    = { 0x01234567, 0x89ABCDEF, 0x263A704D, 0x1BC59EF8, 0x34ACD27E, 0x6590BF81, 0xA7C9E3DF, 0x40B25816, 0xCD9BFAE8, 0x72530164, 0x9EB58CF1, 0xD30A2647, 0xBF501986, 0xEA2C347D };

/* RAMSEG_RIPMD_H */
static const uint32_t RIPMD_H[] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0, 0x00000000 };

/* RAMSEG_RIPMD_K */
static const uint32_t RIPMD_K[] = { 0x00000000, 0x50A28BE6, 0x5A827999, 0x5C4DD124, 0x6ED9EBA1, 0x6D703EF3, 0x8F1BBCDC, 0x7A6D76E9, 0xA953FD4E, 0x00000000 };

/* RAMSEG_RIPMD_X */
static const uint32_t RIPMD_X[]
    = { 0xBEFC5879, 0xBDEF6798, 0x01234567, 0x89ABCDEF, 0x899BDFF5, 0x778BEEC6, 0x5E7092B4, 0xD6F81A3C, 0x768DB97F, 0x7CF9B7DC, 0x74D1A6F3, 0xC0952EB8, 0x9DF7C89B, 0x77C76FDB,
        0x6B370D5A, 0xEF8C4912, 0xBD67E9DF, 0xE8D65C75, 0x3AE49F81, 0x2706DB5C, 0x97FB866E, 0xCD5EDD75, 0xF5137E69, 0xB8C2A04D, 0xBCEFEF98, 0x9E56865C, 0x19BA08C4, 0xD37FE562,
        0xF58BEE6E, 0x69C9C5F8, 0x86413BF0, 0x5C2D97AE, 0x9F5B68DC, 0x5CDEB856, 0x40597C2A, 0xE138B6FD, 0x85C9C5E6, 0x8D65FDBB, 0xCFA41587, 0x62DE039B };

/* RAMSEG_SHA3 */
static const uint32_t RAMSEG_SHA3[]
    = { 0x00082d35, 0x80903a52, 0x00853506, 0x01b0ab42, 0x01072925, 0x7e1ab3fd, 0x004930f5, 0xdcdd9578, 0x00c63915, 0x1b52720e, 0x00000000, 0x00000001,
        0x00000000, 0x00008082, 0x80000000, 0x0000808a, 0x80000000, 0x80008000, 0x00000000, 0x0000808b, 0x00000000, 0x80000001, 0x80000000, 0x80008081,
        0x80000000, 0x00008009, 0x00000000, 0x0000008a, 0x00000000, 0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000, 0x8000808b,
        0x80000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000, 0x00008003, 0x80000000, 0x00008002, 0x80000000, 0x00000080, 0x00000000, 0x0000800a,
        0x80000000, 0x8000000a, 0x80000000, 0x80008081, 0x80000000, 0x00008080, 0x00000000, 0x80000001, 0x80000000, 0x80008008 };



/**
 * @brief Copy data from src to dest. Size is in bytes.
 *
 * @param dest
 * @param src
 * @param n
 */
void memcpy_u32(void *dest, const void *src, size_t n)
{
    /* convert source and destination addresses to pointers, aligned by 32 bits */
    uint32_t       *d = (uint32_t *)dest;
    const uint32_t *s = (const uint32_t *)src;

    /* copy in units of 32 bits (4 bytes) */
    for (size_t i = 0; i < n / 4; ++i)
    {
        d[i] = s[i];
    }

    /* handle remaining bytes if n is not a multiple of 4 */
    uint8_t       *d_byte = (uint8_t *)d + (n / 4) * 4;
    const uint8_t *s_byte = (const uint8_t *)s + (n / 4) * 4;
    for (size_t i = 0; i < n % 4; ++i)
    {
        d_byte[i] = s_byte[i];
    }
}

/**
 * @brief Hash module initialization
 *
 */
void hash_init(void)
{
    uint32_t offset = 0;
    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)SHA256_H, sizeof(SHA256_H));
    offset += sizeof(SHA256_H);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)SHA256_K, sizeof(SHA256_K));
    offset += sizeof(SHA256_K);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)SHA512_H, sizeof(SHA512_H));
    offset += sizeof(SHA512_H);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)SHA512_K, sizeof(SHA512_K));
    offset += sizeof(SHA512_K);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)BLK2S_H, sizeof(BLK2S_H));
    offset += sizeof(BLK2S_H);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)BLK2B_H, sizeof(BLK2B_H));
    offset += sizeof(BLK2B_H);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)BLK2_X, sizeof(BLK2_X));
    offset += sizeof(BLK2_X);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)BLK3_H, sizeof(BLK3_H));
    offset += sizeof(BLK3_H);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)BLK3_X, sizeof(BLK3_X));
    offset += sizeof(BLK3_X);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)RIPMD_H, sizeof(RIPMD_H));
    offset += sizeof(RIPMD_H);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)RIPMD_K, sizeof(RIPMD_K));
    offset += sizeof(RIPMD_K);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)RIPMD_X, sizeof(RIPMD_X));
    offset += sizeof(RIPMD_X);

    memcpy_u32((uint8_t *)ADDR_HASH_SEG_LKEY + offset, (uint8_t *)RAMSEG_SHA3, sizeof(RAMSEG_SHA3));
    offset += sizeof(RAMSEG_SHA3);

    SCE_HASH_OPT3_MODE(0); /* U32 big-endian load constant */
    SCE_HASH_FUNC(HF_INIT);

    SCE_HASH_AR();

    SCE_HASH_MFSM_DONE();
}

/**
 * @brief SHA3 init
 *
 * @param c sha3 context
 * @param mdlen message digest length
 * @return int
 */
int sha3_init(sha3_ctx_t *c, int mdlen)
{
    int i;

    for (i = 0; i < 50; i++)
        c->st.q[i] = 0;
    c->mdlen = mdlen;
    c->rsiz  = 200 - 2 * mdlen;
    c->pt    = 0;
    hash_init();

    return 1;
}

/**
 * @brief SHA3 update
 *
 * @param c sha3 context
 * @param data input data
 * @param len input data length
 * @return int
 */
int sha3_update(sha3_ctx_t *c, const void *data, size_t len)
{
    size_t   i;
    int      j, k;
    uint32_t temp;

    j = c->pt;
    for (i = 0; i < len; i++)
    {
        c->st.b[j++] ^= ((const uint8_t *)data)[i];
        if (j >= c->rsiz)
        {
            /* format ADDR_HASH_SEG_MSG  :
             *  msg in byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77 require to msg in word 0x77665544,0x33221100
             */
            for (k = 0; k < 200 / 4; k += 2)
            {
                temp           = c->st.q[k];
                c->st.q[k]     = c->st.q[k + 1];
                c->st.q[k + 1] = temp;
            }

            /* Fill data into ADDR_HASH_SEG_MSG */
            memcpy_u32((uint8_t *)ADDR_HASH_SEG_MSG, c->st.b, 200);

            SCE_HASH_OPT1_CNT(0);
            SCE_HASH_OPT2_FIRT_BLOCK_CLR();
            SCE_HASH_SET_MSG(0);
            SCE_HASH_OUTPUT(0);
            SCE_HASH_OPT3_MODE(0);

            SCE_HASH_FUNC(HF_SHA3);

            SCE_HASH_AR();
            SCE_HASH_MFSM_DONE();

            for (k = 0; k < 200 / 4; k += 2)
            {
                c->st.q[k]     = ((uint32_t *)ADDR_HASH_SEG_HOUT)[k + 1];
                c->st.q[k + 1] = ((uint32_t *)ADDR_HASH_SEG_HOUT)[k];
            }

            j = 0;
        }
    }
    c->pt = j;

    return 1;
}

/**
 * @brief SHA3 final
 *
 * @param md output data
 * @param c sha3 context
 * @return int
 */
int sha3_final(void *md, sha3_ctx_t *c)
{
    int      i, k;
    uint32_t temp;

    c->st.b[c->pt] ^= 0x06;
    c->st.b[c->rsiz - 1] ^= 0x80;

    /* format ADDR_HASH_SEG_MSG  :
     *  msg in byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77 require to msg in word 0x77665544,0x33221100
     */
    for (k = 0; k < 200 / 4; k += 2)
    {
        temp           = c->st.q[k];
        c->st.q[k]     = c->st.q[k + 1];
        c->st.q[k + 1] = temp;
    }

   /* Fill data into ADDR_HASH_SEG_MSG */
    memcpy_u32((uint8_t *)ADDR_HASH_SEG_MSG, c->st.b, 200);

    SCE_HASH_OPT1_CNT(0);
    SCE_HASH_OPT2_FIRT_BLOCK_CLR();
    SCE_HASH_SET_MSG(0);
    SCE_HASH_OUTPUT(0);
    SCE_HASH_OPT3_MODE(0);

    SCE_HASH_FUNC(HF_SHA3);

    SCE_HASH_AR();
    SCE_HASH_MFSM_DONE();

    for (k = 0; k < 200 / 4; k += 2)
    {
        c->st.q[k]     = ((uint32_t *)ADDR_HASH_SEG_HOUT)[k + 1];
        c->st.q[k + 1] = ((uint32_t *)ADDR_HASH_SEG_HOUT)[k];
    }

    for (i = 0; i < c->mdlen; i++)
    {
        ((uint8_t *)md)[i] = c->st.b[i];
    }

    return 1;
}

/**
 * @brief SHA3 one-time calculation
 *
 * @param in input data
 * @param inlen input data length
 * @param md output data
 * @param mdlen output data length
 */
void sha3(const uint8_t *in, uint32_t inlen, uint8_t *md, uint32_t mdlen)
{
    sha3_ctx_t sha3;

    sha3_init(&sha3, mdlen);
    sha3_update(&sha3, in, inlen);
    sha3_final(md, &sha3);
}

/**
 *  Kangaroo 12 replacement
 *  Maximum input byte length is 2048 bytes
 *  Maximum output byte length is 100 bytes for sha3.
 */
void KTsha3(const unsigned char *input, uint32_t inputByteLen,
                   unsigned char *output, uint32_t outputByteLen,
                   const unsigned char *customization, uint32_t customByteLen)
{
  uint8_t in[2048];
  uint32_t inlen, i;

  inlen = inputByteLen + customByteLen;
  memset(in, 0, 2048);
  for(i=0; i<inputByteLen; i++)
    in[i] = input[i];
  for(i=0; i<customByteLen; i++)
    in[i + inputByteLen] = customization[i];
  sha3(in, inlen, output, outputByteLen);
}

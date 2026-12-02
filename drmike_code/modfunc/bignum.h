#ifndef BIGNUM_H
#define BIGNUM_H

#include <bao.h>

#define BIGNUMSZ 20
#define MAXWORD 28

typedef struct
{
  uint32_t v[BIGNUMSZ];
  uint32_t len;
  uint32_t numbit;
} BIGNUM;

void msb(BIGNUM *x);
void hex2bcd(uint32_t *bcd, uint32_t *hex);
void bcd2ascii(char *strng, uint32_t *num);
void bigprint(char *lbl, BIGNUM v);
void bigclear(BIGNUM *x);
void bigbits(char *lbl, BIGNUM v);
uint32_t iszero(BIGNUM x);
void bigcopy(BIGNUM *dst, BIGNUM src);
void bigright1(BIGNUM *x);
int32_t bigscanbit(BIGNUM x);
void itobig(BIGNUM *a, uint32_t i);
int32_t bigcmp(BIGNUM a, BIGNUM b);
int32_t bigtstbit(BIGNUM x, uint32_t j);
void bigsetbit(BIGNUM *x, uint32_t j);

#endif

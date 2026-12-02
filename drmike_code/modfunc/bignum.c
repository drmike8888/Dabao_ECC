/****************************************************************************
 *                                                                          *
 *    BIGNUM functions to do simple things.                                 *
 *                                                                          *
 ***************************************************************************/

#include "bignum.h"

/* given a bignumber with length set, find msb position
   and set x.numbit */

void msb(BIGNUM *x)
{
  uint8_t mask, *k, chk;
  uint32_t pos;
  
  while((!x->v[x->len - 1]) && x->len)    // if len = 0
    x->len--;
  if(!x->len)                             // then value is zero
  {
    x->numbit = 0;
    return;
  }
  k = (uint8_t*)x->v + x->len*4 - 4;  // point to last word
  pos = (x->len - 1)*32;
  if(k[3])
  {
    chk = k[3];
    pos += 24;
  }
  else if(k[2])
  {
    chk = k[2];
    pos += 16;
  }
  else if(k[1])
  {
    chk = k[1];
    pos += 8;
  }
  else
  {
    chk = k[0];
  }
  mask = 0xF0;
  if(mask & chk)
  {
    pos += 4;
    mask = 0xC0;
    if(mask & chk)
    {
      pos += 2;
      mask = 0x80;
      if(mask & chk)
	pos += 1;
    }
    else
    {
      mask = 0x20;
      if(mask & chk)
	pos += 1;
    }
  }
  else
  {
    mask = 0x0C;
    if(mask & chk)
    {
      pos += 2;
      mask = 0x08;
      if(mask & chk)
	pos += 1;
    }
    else
    {
      mask = 0x02;
      if(mask & chk)
	pos += 1;
    }
  }
  x->numbit = pos + 1;
}

void bigclear(BIGNUM *x)
{
  int32_t i;

  for(i=0; i<BIGNUMSZ; i++)
    x->v[i] = 0;
  x->len = 0;
  x->numbit = 0;
}

/* convert little endian hex to big endian BCD */

/* add two BCD numbers, each 32 words long.
   BCD are big endian, Hex are little endian.
   c = a + b, return carry bit => overflow if set  */

uint32_t bcdadd(uint32_t *c, uint32_t *a, uint32_t *b)
{
  int32_t i, j;
  uint32_t mask, carry, sum, fix, rslt, cmsk;
  uint32_t aup, bup;
  
  carry = 0;
  for(i=MAXWORD-1; i>=0; i--)
  {
    if(!carry && !a[i] && !b[i])
      continue;
    sum = 0;
    rslt = 0;
    mask = 0xf;
    cmsk = 0x1f;
    fix = 6;
    for(j=0; j<7; j++)
    {
      sum = (a[i] & mask) + (b[i] & mask) + carry;
      carry = (sum & cmsk) >> 4*j;
      if(j == 7)
	if((a[i] & 0x80000000) && (b[i] & 0x80000000))
	   carry |= 0x10;
      if(carry > 9)
      {
	sum = (sum + fix) & mask;
	carry = 1 << 4*(j+1);
	if(!carry)
	  carry = 1;
      }
      else
	carry = 0;
      rslt |= sum;
      mask <<= 4;
      cmsk <<= 4;
      fix <<= 4;
    }
    aup = a[i] >> 1;
    bup = b[i] >> 1;
    fix >>= 1;
    mask >>= 1;
    carry >>= 1;
    cmsk = 0xF8000000;
    sum = (aup & mask) + (bup & mask) + carry;
    carry = (sum & cmsk) >> 27;
    if(carry > 9)
    {
      sum = ((sum + fix) & mask) << 1;
      carry = 1;
    }
    else
    {
      sum <<= 1;
      carry = 0;
    }
    rslt |= sum;
    c[i] = rslt;
  }
  return carry;
}

/* multiply BCD by 16 to accept next hex digit */

void mul16(uint32_t *c, uint32_t *a)
{
  int32_t i, leading;
  uint32_t mask, B[MAXWORD], C[MAXWORD], D[MAXWORD], shft[MAXWORD];

  for(i=0; i<MAXWORD; i++)
  {
    B[i] = 0;
    C[i] = 0;
    D[i] = 0;
    shft[i] = 0;
  }
  leading = 1;
  for(i=0; i<MAXWORD; i++)
  {
    if(leading && !a[i])
    {
      leading = 0;
      continue;
    }
    mask = a[i] & 0xf0000000;
    if(i)
      shft[i - 1] |= mask >> 28;
    shft[i] = (a[i] & 0xfffffff) << 4;
  }
  bcdadd(B, a, a);  // a*2
  bcdadd(C, B, B);  // a*4
  bcdadd(D, B, C);  // a*6
  bcdadd(c, shft, D);  // a*16
}

/* convert little endian hex number into
   big endian BCD number */

void hex2bcd(uint32_t *bcd, uint32_t *hex)
{
  int i, j;
  uint32_t work[MAXWORD], nbl[MAXWORD], mask;

  for(i=0; i<MAXWORD; i++)
  {
    work[i] = 0;
    nbl[i] = 0;
  }
  for(j=BIGNUMSZ-1; j>=0; j--)  // find leading bits
  {
    if(hex[j])
      break;
  }
  while(j >= 0)
  {
    mask = 0xf0000000;
    for(i=7; i>=0; i--)
    {
      nbl[MAXWORD-1] = (hex[j] & mask) >> i*4;
      if(nbl[MAXWORD-1] > 9)
	nbl[MAXWORD-1] += 6;
      mul16(work, work);
      bcdadd(work, work, nbl);
      mask >>= 4;
    }
    j--;
  }
  for(i=0; i<MAXWORD; i++)
    bcd[i] = work[i];
}

/* convert BCD number to printable string
   max size is 512 digits or 1536 bits. */

void bcd2ascii(char *strng, uint32_t *num)
{
  uint32_t mask, i, j, m;

  i = 0;              // skip leading words
  while(!num[i])
  {
    i++;
    if(i >= MAXWORD)
    {
      strng[0] = '0';
      strng[1] = 0;
      return;
    }
  }
  mask = 0xf0000000;  // then skip leading zeros
  m = 28;
  while(!(mask & num[i]))
  {
    mask >>= 4;
    m -= 4;
  }
  j = 0;
  while(i < MAXWORD)
  {
    while(mask)
    {
      strng[j] = '0' | ((num[i] & mask) >> m);
      j++;
      mask >>= 4;
      m -= 4;
    }
    i++;
    mask = 0xf0000000;
    m = 28;
  }
}

/* output big numbers in BCD */

void bigprint(char *lbl, BIGNUM v)
{
  char numstrg[MAXWORD*8+2];
  uint32_t bcd[MAXWORD], i;

  for(i=v.len; i<BIGNUMSZ; i++)
    v.v[i] = 0;
  for(i=0; i<MAXWORD*8; i++)
    numstrg[i] = 0;
  mini_printf("%s ", lbl);
  hex2bcd(bcd, v.v);
  bcd2ascii(numstrg, bcd);
  if(v.numbit < 300)
    mini_printf("%s\r\n", numstrg);
  else
  {
    i = 0;
    while((i < 100) && numstrg[i])
    {
      mini_printf("%c", numstrg[i]);
      i++;
    }
    mini_printf("\r\n");
    if(numstrg[i])
      mini_printf("%s\r\n", &numstrg[i]);
  }
}

/* output hex version of BIGNUM */

void bigbits(char *lbl, BIGNUM v)
{
  int32_t i;

  mini_printf("%s ", lbl);
  for(i=BIGNUMSZ-1; i>=0; i--)
    if(v.v[i]) break;
  while(i >= 0)
  {
    mini_printf("%x ", v.v[i]);
    i--;
  }
  mini_printf("\r\n");
}

/* test if number is zero */

uint32_t iszero(BIGNUM x)
{
  if(x.len > 1)
    return 0;
  if(!x.len && !x.numbit)
    return 1;
  if(!x.v[0])
    return 1;
  return 0;
}

/* copy a bignum from src to dst */

void bigcopy(BIGNUM *dst, BIGNUM src)
{
  uint32_t i;

  bigclear(dst);
  for(i=0; i<src.len; i++)
    dst->v[i] = src.v[i];
  dst->len = src.len;
  dst->numbit = src.numbit;
}

/* shift bignum right 1 bit */

void bigright1(BIGNUM *x)
{
  uint32_t mask, i;

  for(i=0; i<x->len; i++)   // assume len < BIGNUMSZ
  {
    mask = x->v[i + 1] & 1;
    x->v[i] >>= 1;
    if(mask)
      x->v[i] |= 0x80000000;
  }
}

/*  find first non zero bit from least sig. bit
    if input zero, return -1, otherwise bit position */

int32_t bigscanbit(BIGNUM x)
{
  uint32_t i, pos, mask;
  
  if(iszero(x))
    return -1;
  pos = 0;
  for(i=0; i<x.len; i++)
  {
    if(!x.v[i])
      pos += 32;
    else
      break;
  }
  mask = 1;
  while(!(mask & x.v[i]))
  {
    pos++;
    mask <<= 1;
  }
  return pos;
}

/* convert 32 bit integer to BIGNUM */

void itobig(BIGNUM *a, uint32_t i)
{
  bigclear(a);
  if(!i) return;
  a->len = 1;
  a->v[0] = i;
  msb(a);
}

/* compare two BIGNUM a : b
   if a > b  => 1
   if a = b  => 0
   if a < b  => -1
   CAREFUL - BIGNUM ARE UNSIGNED!
*/

int32_t bigcmp(BIGNUM a, BIGNUM b)
{
  int32_t i;
  
  if(a.len > b.len)
    return 1;
  if(a.len < b.len)
    return -1;
  for(i=a.len-1; i>=0; i--)
  {
    if(a.v[i] != b.v[i])
    {
      if(a.v[i] > b.v[i])
	return 1;
      else
	return -1;
    }
  }
  return 0;
}

/* return 1 << j & x  */

int32_t bigtstbit(BIGNUM x, uint32_t j)
{
  uint32_t i, mask;

  mask = 1 << (j & 0x1f);     //  bit in word
  i = j >> 5;                 // index
  if(x.v[i] & mask)
    return 1;
  return 0;
}

/* set a specified bit in a BIGNUM
   NOTE: does not change actual size,
         need to adjust when done.  */

void bigsetbit(BIGNUM *x, uint32_t j)
{
  uint32_t i, mask;
  
  mask = 1 << (j & 0x1f);     //  bit in word
  i = j >> 5;                 // index
  x->v[i] |= mask;
}


/***************************************************************************
 *                                                                         *
 *       Low level routines for replacing GNU GMP routines in ECC code.    *
 *       Largest numbers are assumed to be less than 32*63 = 2016 bits.    *
 *       512 security only requires 1024+ bits, so plenty big.             *
 *                                                                         *
 *                     Author = Mike Rosing                                *
 *                      Date = 4 Nov. 2026                                 *
 *                                                                         *
 **************************************************************************/

#include <bao.h>
#include "../daric-sdk/auth.h"
#include "../daric-sdk/address.h"
#include "modfunc.h"
#include <string.h>

BIGNUM baseprime;           // global prime
BIGNUM grp_prime;           // for ECC
BIGNUM prime;               // one of the above
int32_t whichprime;         // 0 for base, 1 for group

/* move words from src to dst */

void move_word(uint32_t *dst, uint32_t *src, uint32_t num)
{
    while (num--)
    {
        *dst++ = *src++;
    }
}

/*  Bug in RTL, this is used to fix ALU inputs. */

void word_move( uint32_t *dst, uint32_t *src, uint32_t num)
{
  uint32_t i, j;

  move_word(dst, src, num);

  for(j=0; j<num; j+=2)
  {
    i = dst[j];
    dst[j] = dst[j + 1];
    dst[j + 1] = i;
  }
}

/* pull out ram clear as separate, same as daric code
   REQUIRED to make sure internal states are cleared.  */

void ramclear(void)
{
#if 0
    SCE_CLR_RESET_RAM();  /* This reset action will clear all scectrl configurations */
    SCE_RAM_CLEAR_DONE(); /* Clear RAM zeroing completion flag */
#endif

    SCE_CLR_RAM();        /* Clear RAM data */
    SCE_RAM_CLEAR_DONE(); /* Clear RAM zeroing completion flag */
}

/* copy from daric code directly (added ramclear??) */

void inv_init(BIGNUM p)
{
    SCE_PKE_OPTNW(p.numbit); /* p length */
    REG_SCE_PKE_PCON = 0;      /* Seg PCON Point = 0 */
    /* N to Seg_PCON */
    memset((uint8_t *)ADDR_PKE_SEG_PCON, 0, p.len*4 + 32); /* clean all ram */
    move_word((uint32_t *)ADDR_PKE_SEG_PCON, p.v, p.len); /* p to Seg_PCON */
    SCE_PKE_FUNC(PIR_INVINIT); /* IR id = RSA Inv Init */
    SCE_PKE_AR();              /* trig func start */
    SCE_PKE_DONE();            /* waiting for done */
}

/* initialize rsa modular math engine
   copied from daric_sdk   */

void mod_init_sum(void)
{
//  REG_SCE_PKE_MIMMCR = PKE_MIMMCR_CONFIG; /* 4 modular multipliers */

  REG_SCE_PKE_OPTMASK = 1;                /* set H = N */
  REG_SCE_PKE_MIMMCR = 0;
  SCE_PKE_OPTNW(prime.numbit);                /* prime length */
  REG_SCE_PKE_PCON = 0;                   /* Seg PCON Pointer = 0 */

  memset((uint8_t *)ADDR_PKE_SEG_PCON, 0, 1024); /* clean constants ram */
  move_word((uint32_t *)ADDR_PKE_SEG_PCON, prime.v, prime.len); /* p to Seg_PCON */
  
  SCE_PKE_FUNC(PIR_RSAINIT); /* IR id = RSA Init */
  SCE_PKE_AR();              /* trig func start */
  SCE_PKE_DONE();            /* waiting for done */
}  

/* Used for accelerator bugs, clearing cache  from daric code */
void mult_clr_cache(void)
{
    SCE_PKE_OPTNW(6144); /* N length */
    memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 6144 / 8);

    REG_SCE_PKE_PIB0   = 0;
    REG_SCE_PKE_PIB1   = 6144 / 32;
    REG_SCE_PKE_MIMMCR = 0x100; /* 1 modular multiplier */

    /* Result in POB */
    REG_SCE_PKE_POB = 0;
    SCE_PKE_FUNC(PIR_RSAMM); /* IR id = RSA Mod Multi */
    SCE_PKE_AR();            /* trig func start */
    SCE_PKE_DONE();          /* waiting for done */
}

/* brute force multiply init, same as daric_sdk without
   complicated tests.  */

void mod_init_mul(void)
{
  uint32_t numbit, hset, hval, lenp, *H;

  ramclear();                             /* clear sce ram data */
  REG_SCE_PKE_OPTMASK = 0;                /* set H = attached value */
  // what happens if I use multipliers??  DOESN'T WORK

  if(prime.numbit > 256)
  {
    mult_clr_cache();             // copy from daric code
    REG_SCE_PKE_MIMMCR = 0x103;   // 4 multipliers 
  }
  else
  {
    REG_SCE_PKE_MIMMCR = 0;
  }
  numbit = prime.numbit;
  
  SCE_PKE_OPTNW(numbit);                  /* prime length */
  REG_SCE_PKE_PCON = 0;                   /* Seg PCON Pointer = 0 */

  memset((uint8_t *)ADDR_PKE_SEG_PCON, 0, 1024); /* clean constants ram */
  move_word((uint32_t *)ADDR_PKE_SEG_PCON, prime.v, prime.len); /* p to Seg_PCON */

/* create H constant = 2^prime_numbit  */

  hset = numbit >> 5;                // number of words
  hval = 1 << (numbit & 0x1F);       // one past msb of prime
  lenp = prime.len;                  // offset into buffer
  if(lenp & 1)
    lenp++;
  hset += lenp;
  H = (uint32_t *)ADDR_PKE_SEG_PCON + hset;
  *H = hval;                               // create 2^numbit after prime
  
  SCE_PKE_FUNC(PIR_RSAINIT); /* IR id = RSA Init */
  SCE_PKE_AR();              /* trig func start */
  SCE_PKE_DONE();            /* waiting for done */

  if(numbit > 256)
  {
    if(numbit & 0xff)
      numbit = (numbit & ~0xff) + 0x100;
    SCE_PKE_OPTNW(numbit);                  /* reset larger prime length */
  }
}  

/*  set internal value of base prime */

void setbase(BIGNUM p)
{
  bigcopy(&baseprime, p);
  whichprime = 0;
}

/*  return internal copy of base prime */

void getbase(BIGNUM *p)
{
  bigcopy(p, baseprime);
}

/*  set internal value of group prime */

void setgroup(BIGNUM p)
{
  bigcopy(&grp_prime, p);
  whichprime = 1;
}

/*  return internal copy of group prime */

void getgroup(BIGNUM *p)
{
  bigcopy(p, grp_prime);
}

/* return which prime is set */

int32_t whichprm(void)
{
  return whichprime;
}


/* copy one of the primes to working prime variable
   0 is baseprime, 1 is group prime.
   inverse can be initialized here, but sum and mul
   require different process to initialize.
*/

void setprime(uint32_t p)
{
  if(p)
    bigcopy(&prime, grp_prime);
  else
    bigcopy(&prime, baseprime);
}

/* get the working prime for modular math */

void getprime(BIGNUM *p)
{
  bigcopy(p, prime);
}

/*  convert arbitrary number modulo a prime.
    Enter with prime, number and space for result.
    Note that ALU is 64 bit aligned, so actual max
    size is 62 words = 1984 bits.  Copied from dabao-sdk
    and daric-sdk, simplified for modulus creation.
*/

void mod_make(BIGNUM prm, BIGNUM x, BIGNUM *rslt)
{
  uint32_t lenp, lenx;

  bigclear(rslt);
  if(x.numbit < prm.numbit)
  {
    move_word(rslt->v, x.v, x.len);        // already modulo the prime
    rslt->len = x.len;
    rslt->numbit = x.numbit;
    return;
  }

/* force sizes to be 64 bit */
  
  lenx = x.len;
  if(x.len & 1)
    lenx++;
  lenx >>= 1;           // convert from 32 bit words to 64 bit
  lenp = prm.len;
  if(prm.len & 1)
    lenp++;
  lenp >>= 1;
  SCE_ALU_DEDS_DWLEN(lenx, lenp);  // tell alu each size

  memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048); /* clean PIB */
  memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 2048);
  word_move((uint32_t *)ADDR_PKE_SEG_PIB, x.v, x.len);  /* copy over x */
  word_move((uint32_t *)ADDR_PKE_SEG_PSIB, prm.v, prm.len);  /* copy over prime */
  
/* setting pointers */
  SCE_ALU_SEGPTR_DE(9, 0);   /* segid = 9, offset = 0; dividend(x) is in Seg_PIB */
  SCE_ALU_SEGPTR_DS(9, 256); /* segid = 9, offset = 256; divisor(x) is in Seg_PSIB */
  SCE_ALU_SEGPTR_QT(11, 0);  /* segid = 11, offset = 0; quotient(q) is in Seg_POB */
  SCE_ALU_SEGPTR_RM(12, 0);  /* segid = 12, offset = 0; remainder(r) is in Seg_PSOB */

/* start */
  SCE_ALU_FUNC(ALU_AF_DIV);
  SCE_ALU_AR();
  SCE_ALU_DONE();

/*  copy remainder, ignore quotient */

  rslt->len = SCE_ALU_RM_DWLEN() * 2; /* word length of remainder */
  move_word(rslt->v, (uint32_t *)ADDR_PKE_SEG_PSOB, rslt->len);
  if(!rslt->v[rslt->len-1])  // remove leading null
    rslt->len--;
  msb(rslt);
}

/*  convert arbitrary string modulo a prime.
    Enter with prime, string and space for result.
    Max prime is 640 bits, but max input is 8191 bits.
    
    Copied from dabao-sdk
    and daric-sdk, simplified for modulus creation.
*/

void hash2mod(BIGNUM prm, uint8_t *x, uint32_t numin, BIGNUM *rslt)
{
  uint32_t lenp, lenx, bitx;

  bigclear(rslt);
  bitx = 8*numin;
  lenx = numin >> 2;
  if(numin & 3)
    lenx++;
  if(bitx < prm.numbit)
  {
    move_word(rslt->v, (uint32_t*)x, lenx);        // already modulo the prime
    rslt->len = lenx;
    msb(rslt);
    return;
  }

/* copy data into SCE ram */
  
  memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048); /* clean PIB */
  memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 2048);
  word_move((uint32_t *)ADDR_PKE_SEG_PIB, (uint32_t*)x, lenx);  /* copy over x */
  word_move((uint32_t *)ADDR_PKE_SEG_PSIB, prm.v, prm.len);  /* copy over prime */

/* force sizes to be 64 bit */

  if(lenx & 1)           
    lenx++;
  lenx >>= 1;           // convert from 32 bit words to 64 bit
  if(lenx > 128)       // only use first 8191 bits
  {
    lenx = 128;
    x[1023] &= 0x7f;
  }
  lenp = prm.len;
  if(prm.len & 1)
    lenp++;
  lenp >>= 1;
  SCE_ALU_DEDS_DWLEN(lenx, lenp);  // tell alu each size
  
/* setting pointers */
  SCE_ALU_SEGPTR_DE(9, 0);   /* segid = 9, offset = 0; dividend(x) is in Seg_PIB */
  SCE_ALU_SEGPTR_DS(9, 256); /* segid = 9, offset = 256; divisor(x) is in Seg_PSIB */
  SCE_ALU_SEGPTR_QT(11, 0);  /* segid = 11, offset = 0; quotient(q) is in Seg_POB */
  SCE_ALU_SEGPTR_RM(12, 0);  /* segid = 12, offset = 0; remainder(r) is in Seg_PSOB */

/* start */
  SCE_ALU_FUNC(ALU_AF_DIV);
  SCE_ALU_AR();
  SCE_ALU_DONE();

/*  copy remainder, ignore quotient */

  rslt->len = SCE_ALU_RM_DWLEN() * 2; /* word length of remainder */
  move_word(rslt->v, (uint32_t *)ADDR_PKE_SEG_PSOB, rslt->len);
  if(!rslt->v[rslt->len-1])  // remove leading null
    rslt->len--;
  msb(rslt);
}

/* hide details of which prime to keep base and group local
   convert number to base prime modulus.  */

void base_make(BIGNUM x, BIGNUM *rslt)
{
  mod_make(baseprime, x, rslt);
}

void grp_make(BIGNUM x, BIGNUM *rslt)
{
  mod_make(grp_prime, x, rslt);
}

/*  y = 1/x mod p with p global prime already set
    return -1 if x = 0, +1 if result possible.  */

int32_t mod_inv(BIGNUM *y, BIGNUM x)
{

  if(iszero(x))
    return -1;
  inv_init(prime);
/* X to Seg_PIB */

    memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048); /* clean PIB */
    memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 2048);
    move_word((uint32_t *)ADDR_PKE_SEG_PIB, x.v, x.len);
    REG_SCE_PKE_PIB0 = 0;

/* Result in POB */

    REG_SCE_PKE_POB = 0;
    SCE_PKE_FUNC(PIR_MODINV); /* IR id = RSA Mod Inv */
    SCE_PKE_AR();             /* trig func start */
    SCE_PKE_DONE();           /* waiting for done */
    while(!(REG_SCE_PKE_SRMFSM & 0x100))  /* waiting for inverse to resolve  */
      {}                                  /* assumes always prime inverse! */
    REG_SCE_PKE_SRMFSM = 0x100;  /* clear result bit */
    memory_fence();

/* Seg_POB to Result */

    bigclear(y);
    move_word(y->v, (uint32_t *)ADDR_PKE_SEG_POB, baseprime.len);
    y->len = baseprime.len;
    msb(y);
    y->len = y->numbit >> 5;
    if(y->numbit & 0x1f)
      y->len++;
    return 1;
}

/*  add c = a + b mod p with p already set */

void mod_add(BIGNUM *c, BIGNUM a, BIGNUM b)
{

  mod_init_sum();
  memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048);   // clear input ram

  REG_SCE_PKE_PIB0 = 0;
  move_word((uint32_t *)ADDR_PKE_SEG_PIB, a.v, a.len);
  REG_SCE_PKE_PIB1 = 64;                        /* split input buffer, two sections */
  move_word((uint32_t *)ADDR_PKE_SEG_PIB + 64, b.v, b.len);
  memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 1024);   // clear output ram
  REG_SCE_PKE_POB = 0;                            
  
  SCE_PKE_FUNC(PIR_RSAMA);                       /* IR id = RSA Mod Add */
  SCE_PKE_AR();                                  /* trigger func start */
  SCE_PKE_DONE();                                /* waiting for done */

/* Seg_POB to Result */

  bigclear(c);
  move_word(c->v, (uint32_t *)ADDR_PKE_SEG_POB, baseprime.len);
  c->len = prime.len;
  msb(c);
}

/*  subtract c = a - b mod p with p already set */

void mod_sub(BIGNUM *c, BIGNUM a, BIGNUM b)
{
  
  mod_init_sum();
  memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048);   // clear input ram

  REG_SCE_PKE_PIB0 = 0;
  move_word((uint32_t *)ADDR_PKE_SEG_PIB, a.v, a.len);
  REG_SCE_PKE_PIB1 = 64;                        /* split input buffer, two sections */
  move_word((uint32_t *)ADDR_PKE_SEG_PIB + 64, b.v, b.len);
  memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 1024);   // clear output ram
  REG_SCE_PKE_POB = 0;                            
  
  SCE_PKE_FUNC(PIR_RSAMS);                       /* IR id = RSA Mod Sub */
  SCE_PKE_AR();                                  /* trigger func start */
  SCE_PKE_DONE();                                /* waiting for done */

/* Seg_POB to Result */

  bigclear(c);
  move_word(c->v, (uint32_t *)ADDR_PKE_SEG_POB, baseprime.len);
  c->len = prime.len;
  msb(c);
}

/* negate a number mod prime x = prime - x  */

void mod_neg(BIGNUM *x)
{
  mod_sub(x, prime, *x);
}

/* multiply c = a *b mod p with p already set */

void mod_mul(BIGNUM *c, BIGNUM a, BIGNUM b)
{
  mod_init_mul();
  memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048);   // clear input ram

  REG_SCE_PKE_PIB0 = 0;
  move_word((uint32_t *)ADDR_PKE_SEG_PIB, a.v, a.len);
  REG_SCE_PKE_PIB1 = 64;                        /* split input buffer, two sections */
  move_word((uint32_t *)ADDR_PKE_SEG_PIB + 64, b.v, b.len);
  memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 1024);   // clear output ram
  REG_SCE_PKE_POB = 0;                            
  
  SCE_PKE_FUNC(PIR_RSAMM);                       /* IR id = RSA Mod mul */
  SCE_PKE_AR();                                  /* trigger func start */
  SCE_PKE_DONE();                                /* waiting for done */

/* Seg_POB to Result */

  bigclear(c);
  move_word(c->v, (uint32_t *)ADDR_PKE_SEG_POB, prime.len);
  c->len = prime.len;
  msb(c);
//  mult_clr_cache();
}
  
/* c = x^y mod p with p already set */

void mod_exp(BIGNUM *c, BIGNUM x, BIGNUM y)
{
  /* test if y = 0, return 1  */

  if(iszero(y))
  {
    itobig(c, 1);
    return;
  }
  mod_init_mul();
    SCE_PKE_OPTEW(y.numbit);        /* set Exponent bit length */

    memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048);  // clear input area
    memset((uint8_t *)ADDR_PKE_SEG_PKB, 0, 1024);  // clear exponent area
    memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 1024);  // clear output area
  
    /* X to Seg_PIB follow X */
    move_word((uint32_t *)ADDR_PKE_SEG_PIB, x.v, x.len);
    REG_SCE_PKE_PIB0 = 0;
    /* Y to Seg_PKB */
    move_word((uint32_t *)ADDR_PKE_SEG_PKB, y.v, y.len);
    REG_SCE_PKE_PKB = 0;

    /* Result in POB */
    REG_SCE_PKE_POB = 0;
    SCE_PKE_FUNC(PIR_RSAME); /* IR id = RSA Mod Exponential */
    SCE_PKE_AR();            /* trigger function start */
    SCE_PKE_DONE();          /* waiting for done */

    /* Seg_POB to Result */
    bigclear(c);
    move_word(c->v, (uint32_t *)ADDR_PKE_SEG_POB, prime.len);
    c->len = prime.len;
    msb(c);
}

/*  c = a / b mod prime
    return -1 if b = 0, +1 otherwise.  */

int32_t mod_div(BIGNUM *c, BIGNUM a, BIGNUM b)
{
  BIGNUM nvrs;

  if(mod_inv(&nvrs, b) < 0)
    return -1;
  mod_mul(c, a, nvrs);
  return 1;
}

/* try GCD and see what happens */

void mod_gcd(BIGNUM *gcd, BIGNUM a, BIGNUM b)
{
  uint32_t dlen;

/* ensure 64 bit size numbers */

  if(a.len > b.len) dlen = (a.len + 1) & ~1;
  else dlen = (b.len + 1) & ~1;

    SCE_PKE_OPTNW(dlen * 32);  /* bit length */

    memset((uint8_t *)ADDR_PKE_SEG_PIB, 0, 2048);
    memset((uint8_t *)ADDR_PKE_SEG_POB, 0, 1024);
    /* X to Seg_PIB */
    move_word((uint32_t *)ADDR_PKE_SEG_PIB, a.v, a.len);
    REG_SCE_PKE_PIB0 = 0;
    /* Y to Seg_PIB follow X */
    move_word((uint32_t *)ADDR_PKE_SEG_PIB + dlen, b.v, b.len);
    REG_SCE_PKE_PIB1 = dlen;
    /* Result in POB */
    REG_SCE_PKE_POB = 0;
    SCE_PKE_FUNC(PIR_GCD); /* IR id = GCD */
    SCE_PKE_AR();          /* trig func start */
    SCE_PKE_DONE();        /* waiting for done */

    /* Seg_POB to Result */
    move_word(gcd->v, (uint32_t *)ADDR_PKE_SEG_POB, dlen);
    gcd->len = dlen;
    msb(gcd);
    gcd->len = gcd->numbit >> 5;
    if(gcd->numbit & 0x1F) gcd->len++;
}

/* Dabao book random */
/* Returns 0 on success, -1 on bad argument, -2 on timeout. */
int trng_gen(uint32_t *buf, uint32_t word_count)
{
  if (word_count == 0 || word_count > TRNG_MAX_WORDS)
    return -1;

  REG_SCE_CTRL_FIFOEN |= 0x20;                 /* enable FIFO-5 */
  REG_SCE_CTRL_FIFOCLR = 0x0000FF05;             /* clear FIFO-5  */
  __asm__ volatile ("fence" ::: "memory");

  TRNG_CRSRC    = 0xFFFF;
  TRNG_CRANA    = 0xFFFF;
  TRNG_OPT      = 0x10040;
  TRNG_POSTPROC = 0xF821;
  TRNG_CHAIN0   = 0xFFFFFFFE;
  TRNG_CHAIN1   = 0xFFFFFFFC;
  __asm__ volatile ("fence" ::: "memory");

  TRNG_AR = 0x5A;             /* start */
  __asm__ volatile ("fence" ::: "memory");
/* Bounded wait. A stalled TRNG must not hang the caller. */
  uint64_t t0 = millis();
  while (FIFO5_COUNT() < word_count) {
    if (millis() - t0 > TRNG_TIMEOUT_MS) {
      TRNG_AR = 0xA5;
      return -2;
    }
  }
  
  for (uint32_t i = 0; i < word_count; i++)
    buf[i] = RNG_BUF_B[i];

  TRNG_AR = 0xA5;                /* stop */
  REG_SCE_CTRL_FIFOEN &= ~0x20;
  __asm__ volatile ("fence" ::: "memory");
  return 0;
}

/* generate random number for the prime
   already set. Fails with 0 as result.  */

void mod_rand(BIGNUM *x)
{
  uint32_t i;
  BIGNUM t;
  
  bigclear(&t);
  i = 0;
  while(i < 10)
  {
    if(trng_gen(t.v, prime.len) < 0)
      i++;
    else
      break;
  }
  t.len = prime.len;
  msb(&t);
  mod_make(prime, t, x);
}

/* compute Legendre symbol for number
   modulo prime already set  */

int32_t lgndr(BIGNUM a)
{
  BIGNUM pwr, lgn;
  
/* compute pwr = (prime - 1)/2 = prime >> 1 */
  
  bigcopy(&pwr, prime);
  bigright1(&pwr);
  mod_exp(&lgn, a, pwr);
  if(lgn.len > 1)            // if p-1, not quadratic residue
    return -1;
  return 1;
}

/* compute a = b^i mod p with i a signed integer
   and prime already set. */

void mod_powi(BIGNUM *a, BIGNUM b, int32_t i)
{
  BIGNUM pow, tmp;
  int32_t sign;

  sign = 0;
  if(i < 0)
  {
    sign = 1;
    i = -i;
  }
  itobig(&pow, i);
  mod_exp(&tmp, b, pow);
  if(sign)
    mod_inv(a, tmp);
  else
    bigcopy(a, tmp);
}

/*  compute square root mod p
    x = sqrt(a) mod p
    Return 1 on success, 0 if a is not
    a quadratic residue mod n.  */

int mod_sqrt(BIGNUM *x, BIGNUM a)
{
  BIGNUM n, q, y, b, t, t1, one;
  int32_t e, i, r, cmp, m;

  if(lgndr(a) <= 0 )  // no point if not a quadratic residue
    return 0;
  
/* is modulus ~ 3 mod 4?
    sqrt(x) = a^(p+1/4)*/

  if((prime.v[0] & 3) == 3)
  {
    bigcopy(&q, prime);
    itobig(&one, 1);
    mod_add(&q, q, one);
    bigright1(&q);
    bigright1(&q);
    mod_exp(x, a, q);
    return 1;
  }

  /* mpz_inits(n, q, y, b, t, t1, NULL); */

/*  p - 1 = 2^e * q  */
  
  bigcopy(&q, prime);
  itobig(&one, 1);
  mod_sub(&q, q, one);

  e = bigscanbit(q);
  i = e;
  while(i)
  {
    bigright1(&q);
    i--;
  }

/*  find a generator = non residue  */

  i = 1;
  while(i >= 0)
  {
    mod_rand(&n);
    i = lgndr(n);
  }
  
/*  initialize working components  */

  mod_exp(&y, n, q);                 /* y = n^q */
  r = e;
  mod_sub(&q, q, t);                 /* q = (q-1)/2 */
  bigright1(&q);
  mod_exp(x, a, q);                  /* x = a^q */
  mod_mul(&b, *x, *x);               /* b = x^2 * a */
  mod_mul(&b, b, a);
  mod_mul(x, *x, a);                 /* x = a^(q+1) */
  
/*  loop on algorithm until finished or failure.  */

  cmp = bigcmp(b, one);
  while(cmp)
  {
    m = 1;
    bigcopy(&t1, b);
    while(m < r)
    {
      mod_mul(&t1, t1, t1);   // t1 = t1^2
      if(!bigcmp(t1, one))
	 break;
      m++;
    }
    if(r == m)
      return 0;                     // should never get here
    i = r - m - 1;
    bigcopy(&t, y);
    while(i)
    {
      mod_mul(&t, t, t);
      i--;
    }
    mod_mul(&y, t, t);
    r = m;
    mod_mul(x, *x, t);
    mod_mul(&b, b, y);
    cmp = bigcmp(b, one);
  }
  return 1;
}

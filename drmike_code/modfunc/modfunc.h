/***************************************************************************
 *                                                                         *
 *       Low level routines and structures for replacing GNU GMP routines  *
 *     in ECC code.  Largest numbers are assumed to be less than 32*20 =   *
 *     640 bits.                                                           *
 *                                                                         *
 *                     Author = Mike Rosing                                *
 *                      Date = 4 Nov. 2026                                 *
 *                                                                         *
 **************************************************************************/
#ifndef MODFUNC_H
#define MODFUNC_H

#include "bignum.h"

void move_word(uint32_t *dst, uint32_t *src, uint32_t num);
void setbase(BIGNUM p);
void getbase(BIGNUM *p);
void setgroup(BIGNUM p);
void getgroup(BIGNUM *p);
void setprime(uint32_t p);
void getprime(BIGNUM *p);
int32_t whichprm(void);
void mod_make(BIGNUM prm, BIGNUM x, BIGNUM *rslt);
void hash2mod(BIGNUM prm, uint8_t *x, uint32_t numin, BIGNUM *rslt);
void base_make(BIGNUM x, BIGNUM *rslt);
void grp_make(BIGNUM x, BIGNUM *rslt);
int32_t mod_inv(BIGNUM *y, BIGNUM x);
void mod_add(BIGNUM *c, BIGNUM a, BIGNUM b);
void mod_sub(BIGNUM *c, BIGNUM a, BIGNUM b);
void mod_neg(BIGNUM *x);
void mod_mul(BIGNUM *c, BIGNUM a, BIGNUM b);
void mod_exp(BIGNUM *c, BIGNUM x, BIGNUM y);
int32_t mod_div(BIGNUM *c, BIGNUM a, BIGNUM b);
void mod_gcd(BIGNUM *gcd, BIGNUM a, BIGNUM b);
int trng_gen(uint32_t *buf, uint32_t word_count);
void mod_rand(BIGNUM *x);
int32_t lgndr(BIGNUM a);
void mod_powi(BIGNUM *a, BIGNUM b, int32_t i);
int mod_sqrt(BIGNUM *x, BIGNUM a);

#endif

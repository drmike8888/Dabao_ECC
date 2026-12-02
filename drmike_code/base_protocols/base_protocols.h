#ifndef BASE_PROTOCOLS_H
#define BASE_PROTOCOLS_H

#include "../modfunc/modfunc.h"
#include "../eliptic/eliptic.h"
#include "sha3.h"

typedef struct
{
  BIGNUM c;
  BIGNUM d;
}ECDSA;

typedef struct
{
  POINT Q;
  BIGNUM s;
}SCHNORR;
  
/* typedef struct */
/* { */
/*   uint32_t  cofactor; */
/*   BIGNUM order; */
/*   POINT Base; */
/*   CURVE E; */
/* }BASE_SYSTEM; */

typedef struct
{
  BIGNUM r;              // group order
  BIGNUM q;              // base prime
  CURVE  E;
  POINT  P1;
}ECCSYS;

void hash(BIGNUM *hsh, uint8_t *dat, int32_t len, BIGNUM prm);
void gen_key(BIGNUM *sk, POINT *PK, uint8_t *phrase, ECCSYS bse);
void diffie_hellman(BIGNUM *keyshare, BIGNUM my_key, POINT Their_key, CURVE E);
void mqv_ephem(BIGNUM *ephm, POINT *Eph, ECCSYS bse);
void mqv_share(BIGNUM *keyshare, BIGNUM my_key,
	       BIGNUM my_ephm, POINT My_Ephm,
	       POINT Their_key, POINT Their_Ephm,
	       ECCSYS bse);
void ecdsa_sign(ECDSA *sig, BIGNUM sk,
	       uint8_t *msg, int32_t len, ECCSYS base);
int32_t ecdsa_verify(ECDSA sig, POINT Pk, uint8_t *msg, uint32_t len, 
		ECCSYS base);
void schnorr_sign(SCHNORR *sig, BIGNUM sk, 
		  uint8_t *msg, int32_t len, ECCSYS base);
int schnorr_verify(SCHNORR sig, POINT Pk, uint8_t *msg,
		   int32_t len, ECCSYS base);

#endif

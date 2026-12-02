/********************************************************************
 *                                                                  *
 *   Subroutines to operate basic elliptic curve protocols.         *
 *   Includes public/private key generation, secret key sharing     *
 *   using public keys and digital signatures.                      *
 *                                                                  *
 *******************************************************************/

#include "base_protocols.h"

/*  Hash to specified order using SHA256.
    Enter with pointer to data as bytes, and number of bytes.
    Returns value mod n.
    NOTE: we assume n is twice the protection level.  Protection
    levels are 128, 192 and 256 bits, so we add 16, 24 or
    32 bytes to ensure result mod p is actually random.  See
    IETF irtf-cfrg-hash-to-curve-11 section 5 for details.
*/

void hash(BIGNUM *hsh, uint8_t *dat, int32_t len, BIGNUM prm)
{
  uint8_t outp[200], dst[24] = "Hash_b pring&sig";
  int32_t m, k, b;

/*  find security level and add to bit size of prime  */
  
  m = prm.numbit;
  if(m < 320)
    k = 128;
  else if(m < 448)
    k = 192;
  else
    k = 256;
  b = m + k;
  if(b & 7)
    b = (b >> 3) + 1;
  else
    b >>= 3;
  for(m=0; m<200; m++)
    outp[m] = 0;
  KTsha3(dat, len, outp, b, dst, 16);

/*  convert hash bytes into an integer  */

  hash2mod(prm, outp, b, hsh);
}

/*  convert input phrase into private and public key on given curve.
    pre-initialze sk and PK before calling.  phrase is assumed to
    be null terminated C string.  Input curve and base point should
    be same for all users.  */

void gen_key(BIGNUM *sk, POINT *PK, uint8_t *phrase, ECCSYS bse)
{
  int32_t np;
  
  np = 0;
  while(phrase[np]) np++;
  hash(sk, phrase, np, bse.r);
  elptic_mul(PK, bse.P1, *sk, bse.E);
}

/*  Compute Diffie-Hellman key share using my private key and other sides
    public key.  Input curve to operate on.  Returns x value of point as
    shared key.
*/

void diffie_hellman(BIGNUM *keyshare, BIGNUM my_key, POINT Their_key, CURVE E)
{
  POINT Tmp;

  elptic_mul(&Tmp, Their_key, my_key, E);
  bigcopy(keyshare, Tmp.x);
}

/*  create random value and use that as ephemeral key to
    generate random point for transmission to other side.
    Enter with base system.
    Returns key and point (which were pre-initialized).
*/

void mqv_ephem(BIGNUM *ephm, POINT *Eph, ECCSYS bse)
{
  mod_rand(ephm);
  elptic_mul(Eph, bse.P1, *ephm, bse.E);
}

/*  NIST avf(x) function. Take bottom half of x value ored with
    2^(f/2) where f is number of bits in point order.
*/

void avf(BIGNUM *z, BIGNUM x, ECCSYS bse)
{
  long f, i;

  f = (bse.r.numbit + 1) >> 1 ;
  bigclear(z);
  for(i=0; i<f; i++)
  {
    if(bigtstbit(x, i))
      bigsetbit(z, i);
  }
  bigsetbit(z, f);
  z->len = f >> 5;
  if(f & 0x1f)
    z->len++;
  msb(z);
}

/*  Compute MQV key share using my private and public key, 
    my ephemeral private and public key, their public key
    and ephemeral public key along with base system.
*/

void mqv_share(BIGNUM *keyshare, BIGNUM my_key,
	       BIGNUM my_ephm, POINT My_Ephm,
	       POINT Their_key, POINT Their_Ephm,
	       ECCSYS bse)
{
  POINT U;
  BIGNUM s, z;

/*  compute s = k + R.x * sk  */

  avf(&z, My_Ephm.x, bse);
  setprime(1);
  mod_mul(&s, z, my_key);
  mod_add(&s, s, my_ephm);
  setprime(0);
  
/*  compute U = R' + R.x' * P'  */

  avf(&z, Their_Ephm.x, bse);
  elptic_mul(&U, Their_key, z, bse.E);
  elptic_sum(&U, U, Their_Ephm, bse.E);

/*  compute key share value = r*s*U (x component)  */

  elptic_mul(&U, U, s, bse.E);
  /* if(bse.cofactor > 1) */
  /* { */
  /*   itobig(&z, bse.cofactor); */
  /*   elptic_mul(&U, U, z, bse.E); */
  /* } */
  bigcopy(keyshare, U.x);
}

/* Elliptic Curve Digital Signature Algorithm (ECDSA)  
   Enter with public key, secret key, message, and
   base system.  Returns signature struct (which must be
   pre-initialized).
*/

void ecdsa_sign(ECDSA *sig, BIGNUM sk,
	       uint8_t *msg, int32_t len, ECCSYS base)
{
  BIGNUM k, e, tmp;
  POINT R;

  setprime(0);                          // work at base prime
  hash(&e, msg, len, base.r);        // hash message to prime
  mod_rand(&k);
  elptic_mul(&R, base.P1, k, base.E);
  mod_make(base.r, R.x, &sig->c);  // translate R.x to base point order
  setprime(1);                         // work at group prime
  mod_mul(&tmp, sk, sig->c);
  mod_add(&tmp, tmp, e);
  mod_div(&sig->d, tmp, k);   // d = (e + sk*c)/k
  setprime(0);                         // back to base prime
}

/* ECDSA verify routine.
   Enter with signature struct, base system and signers public key
   along with the message that was signed.
   returns 1 on success, 0 on failure.
*/

int32_t ecdsa_verify(ECDSA sig, POINT Pk, uint8_t *msg, uint32_t len, 
		ECCSYS base)
{
  BIGNUM h, h1, h2, e;
  POINT R, S, T;
  int32_t rtn;
  
  hash(&e, msg, len, base.r);        // hash message to prime
  setprime(1);                          // switch to group order prime
  mod_inv(&h, sig.d);
  mod_mul(&h1, e, h);
  mod_mul(&h2, sig.c, h);
  setprime(0);                          // back to base prime
  elptic_mul(&T, Pk, h2, base.E);
  elptic_mul(&S, base.P1, h1, base.E);
  elptic_sum(&R, T, S, base.E);
  mod_make(base.r, R.x, &h);        // convert R.x mod n
  if(!bigcmp(h, sig.c))                // check it's good
    rtn = 1;
  else
    rtn = 0;
  return rtn;
}

/* Schnorr signature, one of the versions.
   Similar to ECDSA, but output is a point + value.
   Enter with public key, secret key, message, and
   base system.  Returns signature struct.
   Max message size is 2000 bytes.
*/

void schnorr_sign(SCHNORR *sig, BIGNUM sk, 
	       uint8_t *msg, long len, ECCSYS base)
{
  BIGNUM k, e, tmp;
  uint8_t cat[2048];
  int32_t xsz, ysz, i;
  
  mod_rand(&k);
  elptic_mul(&sig->Q, base.P1, k, base.E);
//  xsz = (mpz_sizeinbase(sig->Q.x, 16) + 1)/2;
  xsz = sig->Q.x.len;
  ysz = sig->Q.y.len;
  /* cat = (unsigned char*)malloc(len + 2*xsz + 2); */
  /* mpz_export(cat, NULL, -1, 1, 0, 0, sig->Q.x); */
  /* mpz_export(&cat[xsz], NULL, -1, 1, 0, 0, sig->Q.y); */

  move_word((uint32_t*)cat, sig->Q.x.v, xsz);
  move_word((uint32_t*)(&cat[xsz*4]), sig->Q.y.v, ysz);
  xsz += ysz;
  xsz *= 4;
  for(i=0; i<len; i++)
    cat[xsz + i] = msg[i];
  hash(&e, cat, len+xsz, base.r);        // hash message to prime
  setprime(1);                              // group order operations
  mod_mul(&tmp, sk, e);
  mod_sub(&sig->s, k, tmp);
  setprime(0);                               // back to base prime
}

/*  Schnorr verify.
    Enter with signature, public key, message, length and
    system.  Returns 1 if pass, 0 if fail.
*/

int schnorr_verify(SCHNORR sig, POINT Pk, uint8_t *msg,
		   int32_t len, ECCSYS base)
{
  BIGNUM e;
  uint8_t cat[2048];
  int32_t xsz, ysz, i;
  POINT U, V, Qck;
  
  xsz = sig.Q.x.len;
  ysz = sig.Q.y.len;
//  xsz = (mpz_sizeinbase(sig.Q.x, 16) + 1)/2;

  /* cat = (unsigned char*)malloc(len + 2*xsz + 2); */
  /* mpz_export(cat, NULL, -1, 1, 0, 0, sig.Q.x); */
  /* mpz_export(&cat[xsz], NULL, -1, 1, 0, 0, sig.Q.y); */
  move_word((uint32_t*)cat, sig.Q.x.v, xsz);
  move_word((uint32_t*)(&cat[xsz*4]), sig.Q.y.v, ysz);
  xsz += ysz;
  xsz *= 4;
  for(i=0; i<len; i++)
    cat[xsz + i] = msg[i];
  hash(&e, cat, len+xsz, base.r);        // hash message to prime
  elptic_mul(&U, base.P1, sig.s, base.E);
  elptic_mul(&V, Pk, e, base.E);
  elptic_sum(&Qck, U, V, base.E);  // compute Q from signature

/*  verify computed Q matches signature Q  */
  
  if((bigcmp(sig.Q.x, Qck.x)) && (bigcmp(sig.Q.y, Qck.y)))
    i = 1;
  else
    i = 0;
  return i;
}

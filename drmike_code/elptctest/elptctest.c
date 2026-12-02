/***********************************************************
 *                                                         *
 *    Verify elliptic routines work as required.           *
 *   using threshold.curve from github example             *
 *                                                         *
 **********************************************************/

#include "../clocks/clock.h"
#include "../modfunc/modfunc.h"
#include "../eliptic/eliptic.h"
#include "../poly_eliptic/poly_eliptic.h"

typedef struct
{
  BIGNUM r;
  BIGNUM q;
  POLY   irrd;
  CURVE  E;
  POINT  G1;
  POLY_POINT G2;
}ECCSYS;

#include "../threshcrypt/curve_128_07.dabao"
#include "../threshcrypt/curve_128_11.dabao"
#include "../threshcrypt/curve_128_13.dabao"

int main(void)
{
  POINT P, Q, R;
  CURVE E;
  BIGNUM r, prm, f;

  bao_init();
  setpkeclk(); 
  /* q=0x5D22F015B3BF351569B25C2C417395FEC9F38CB3BF2E8A890AF19C61ADD6171EBC7A4138568FC42C01 */
  bigclear(&prm);
  prm.v[10] = 0x5D;
  prm.v[9] = 0x22F015B3;
  prm.v[8] = 0xBF351569;
  prm.v[7] = 0xB25C2C41;
  prm.v[6] = 0x7395FEC9;
  prm.v[5] = 0xF38CB3BF;
  prm.v[4] = 0x2E8A890A;
  prm.v[3] = 0xF19C61AD;
  prm.v[2] = 0xD6171EBC;
  prm.v[1] = 0x7A413856;
  prm.v[0] = 0x8FC42C01;
  prm.len = 11;
  prm.numbit = 327;
  setbase(prm);

  /* r=0x720299AFEAC0ED4D8CCACC995C0081691A123AB342DBC235EE42356979E0A5680D */
  bigclear(&f);
  f.v[8] = 0x72;
  f.v[7] = 0x0299AFEA;
  f.v[6] = 0xC0ED4D8C;
  f.v[5] = 0xCACC995C;
  f.v[4] = 0x0081691A;
  f.v[3] = 0x123AB342;
  f.v[2] = 0xDBC235EE;
  f.v[1] = 0x42356979;
  f.v[0] = 0xE0A5680D;
  f.len = 9;
  f.numbit = 263;
  setgroup(f);
  setprime(0);          // test with base prime

  bigprint("prime=", prm);
  
  /* a4=0x3916FD4FF0EC762C41E0B94857D6D5376E38490139B5D27C9C2CC04D54BFCCF2E46093D366391C2C5D */

  bigclear(&E.a4);
  E.a4.v[10] = 0x39;
  E.a4.v[9] = 0x16FD4FF0;
  E.a4.v[8] = 0xEC762C41;
  E.a4.v[7] = 0xE0B94857;
  E.a4.v[6] = 0xD6D5376E;
  E.a4.v[5] = 0x38490139;
  E.a4.v[4] = 0xB5D27C9C;
  E.a4.v[3] = 0x2CC04D54;
  E.a4.v[2] = 0xBFCCF2E4;
  E.a4.v[1] = 0x6093D366;
  E.a4.v[0] = 0x391C2C5D;
  E.a4.len = 11;
  E.a4.numbit = 326;
  
  /* a6 = 260F538AA09DA41D81407B858FE48E24F4258600D123E1A8681DD588E32A88A1ED95B7E2442612C83E */
  bigclear(&E.a6);
  E.a6.v[10] = 0x26;
  E.a6.v[9] = 0x0F538AA0;
  E.a6.v[8] = 0x9DA41D81;
  E.a6.v[7] = 0x407B858F;
  E.a6.v[6] = 0xE48E24F4;
  E.a6.v[5] = 0x258600D1;
  E.a6.v[4] = 0x23E1A868;
  E.a6.v[3] = 0x1DD588E3;
  E.a6.v[2] = 0x2A88A1ED;
  E.a6.v[1] = 0x95B7E244;
  E.a6.v[0] = 0x2612C83E;
  E.a6.len = 11;
  E.a6.numbit = 326;

  bigprint("curve: y^2 = x^3 +", E.a4);
  bigprint("*x +", E.a6);

  mod_rand(&r);
  elptic_embed(&P, &Q, r, E);
  point_printf("P1: ", P);
  point_printf("P2: ", Q);

  elptic_sum(&R, Q, Q, E);
  point_printf("2 P2: ", R);
  itobig(&r, 13);
  elptic_mul(&R, P, r, E);
  point_printf("13*P1: ", R);
}
  
  

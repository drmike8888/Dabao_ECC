/*************************************************************************
 *                                                                       *
 *    Test base protocols subroutines.  Modified from ECC book code to   *
 *    use specific primes and curves with single group prime structure.  *
 *                                                                       *
 *                          Author = Mike Rosing                         *
 *                           Date = 30 Nov. 2026                         *
 *                                                                       *
 ************************************************************************/

#include <bao.h>
#include "../base_protocols/base_protocols.h"
#include "../base_protocols/io.h"
#include "../base_protocols/prime_curves.h"
#include "../clocks/clock.h"

uint8_t sigtest1[2050];
uint8_t sigtest2[2050];

void main(void)
{
  CURVE *E;
  int ck, deg;
  POINT My, Th;
  ECCSYS *curvedat;
  uint8_t passphrase[68], *ch;
  BIGNUM sk, tk, keyshare, sharekey;
  BIGNUM myshare, thrshare, myrand, thrand;
  POINT Rk, Tk;
  ECDSA sig;
  uint64_t  tm0, tm1;
  uint32_t  x;
  
/* set up core dabao sdk operation */
  
  bao_init();
  setpkeclk();

/* request security level and prime base choice */
  
 start:
  ck = scanum("which security level (128, 192, 256)?");
  if((ck != 128) && (ck != 192) && (ck != 256))
    goto start;
  if(ck == 128)
  {
    deg = scanum("which prime(1-8)?");
    if((deg < 1) || (deg > 8))
      goto start;
    if(deg == 1)
      curvedat = &curve_128_1;
    else if(deg == 2)
      curvedat = &curve_128_2;
    else if(deg == 3)
      curvedat = &curve_128_3;
    else if(deg == 4)
      curvedat = &curve_128_4;
    else if(deg == 5)
      curvedat = &curve_128_5;
    else if(deg == 6)
      curvedat = &curve_128_6;
    else if(deg == 7)
      curvedat = &curve_128_7;
    else 
      curvedat = &curve_128_8;
  }
  else if(ck == 192)
  {
    deg = scanum("which prime(1-8)?");
    if((deg < 1) || (deg > 8))
      goto start;
    if(deg == 1)
      curvedat = &curve_192_1;
    else if(deg == 2)
      curvedat = &curve_192_2;
    else if(deg == 3)
      curvedat = &curve_192_3;
    else if(deg == 4)
      curvedat = &curve_192_4;
    else if(deg == 5)
      curvedat = &curve_192_5;
    else if(deg == 6)
      curvedat = &curve_192_6;
    else if(deg == 7)
      curvedat = &curve_192_7;
    else 
      curvedat = &curve_192_8;
  }
  else
  {
    deg = scanum("which prime(1-8)?");
    if((deg < 1) || (deg > 8))
      goto start;
    if(deg == 1)
      curvedat = &curve_256_1;
    else if(deg == 2)
      curvedat = &curve_256_2;
    else if(deg == 3)
      curvedat = &curve_256_3;
    else if(deg == 4)
      curvedat = &curve_256_4;
    else if(deg == 5)
      curvedat = &curve_256_5;
    else if(deg == 6)
      curvedat = &curve_256_6;
    else if(deg == 7)
      curvedat = &curve_256_7;
    else 
      curvedat = &curve_256_8;
  }

/* set up modular math background primes */
  
  setbase(curvedat->q);
  setgroup(curvedat->r);
  bigprint("q:", curvedat->q);                         // used with pari/gp to find bugs
  point_printf("P1:", curvedat->P1);
  setprime(0);                       // start with base
  E = &curvedat->E;                  // reduce verbosity

/* input pass phrases for each side to create private and public keys */
  
  for(ck=0; ck<68; ck++)
    passphrase[ck] = 0;
  mini_printf("Enter 'my side' pass phrase: ");
  ch = (uint8_t*)getline();
  ck = 0;
  while(ch[ck]) ck++;
  for(deg=0; deg<ck; deg++)
    passphrase[deg] = ch[deg];
  mini_printf("\r\n");
  
  tm0 = millis();
  gen_key(&sk, &My, passphrase, *curvedat);
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("key gen time: %u\r\n", x);
  bigprint("secret key:", sk);
  point_printf("public key:", My);
  
  for(ck=0; ck<68; ck++)
    passphrase[ck] = 0;
  mini_printf("Enter 'other side' pass phrase: ");
  ch = (uint8_t*)getline();
  ck = 0;
  while(ch[ck]) ck++;
  for(deg=0; deg<ck; deg++)
    passphrase[deg] = ch[deg];
  mini_printf("\r\n");
  tm0 = millis();
  gen_key(&tk, &Th, passphrase, *curvedat);
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("key gen time: %u\r\n", x);
  bigprint("other secret:", tk);
  point_printf("other public:", Th);

/*  show pure diffie-helmann output */
  
  mini_printf("diffie-helmann result:\r\n");
  tm0 = millis();
  diffie_hellman(&keyshare, sk, Th, *E);
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("diffie-helmann time: %u\r\n", x);
  bigprint("my side:   ", keyshare);

  tm0 = millis();
  diffie_hellman(&sharekey, tk, My, *E);
  tm1 = millis();
  bigprint("their side:", sharekey);
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("diffie-helmann time: %u\r\n", x);
  mini_printf("\r\n");

/* generate random points to show how MQV works */
  
  tm0 = millis();
  mqv_ephem(&myrand, &Rk, *curvedat);   // send Rk to "other" side
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("mqv ephemeral gen time: %u\r\n", x);
  bigprint("my rand:", myrand);
  point_printf("Rk:", Rk);
  tm0 = millis();
  mqv_ephem(&thrand, &Tk, *curvedat);   // send Tk to "my" side
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("mqv ephemeral gen time: %u\r\n", x);
  tm0 = millis();
  mqv_share(&myshare, sk, myrand, Rk, Th, Tk, *curvedat);   // my side computes this
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("mqv time: %u\r\n", x);
  bigprint("their rand:", thrand);
  point_printf("Tk:", Tk);
  tm0 = millis();
  mqv_share(&thrshare, tk, thrand, Tk, My, Rk, *curvedat);  // other side computes this
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("mqv time: %u\r\n", x);
  bigprint("my side MQV:", myshare);
  bigprint("other side :", thrshare);
  
/*  now create a test for a digital signature  */

  mini_printf("\r\nDigital Signature Test\r\n");
  mini_printf("  Max size 2048 bytes\r\n");
  for(deg=0; deg<2048; deg++)
  {
    sigtest1[deg] = 0;
    sigtest2[deg] = 0;
  }
  mini_printf("Enter text, terminate with ^D\r\n");
  deg=0;
  ck =  uart2_getc();
  while(ck < 0)
    ck = uart2_getc();
  sigtest1[deg] = ck;
  while((sigtest1[deg] != 0x04) && (deg < 2*1024))
  {
    deg++;
    ck =  uart2_getc();
    while(ck < 0)
      ck = uart2_getc();
    sigtest1[deg] = ck;
  }
  if(deg < 2048)
    sigtest1[deg] = 0;
  mini_printf("msg len: %d\r\n", deg);
  tm0 = millis();
  ecdsa_sign(&sig, sk, sigtest1, deg, *curvedat);
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("ecdsa sign time: %u\r\n", x);
  bigprint("sig c value:", sig.c);
  bigprint("sig d value:", sig.d);
  
/*  and check that the verify routine works  */

  mini_printf("Re-enter text, terminate with ^D\r\n");
  deg=0;
  ck =  uart2_getc();
  while(ck < 0)
    ck = uart2_getc();
  sigtest2[deg] = ck;
  while((sigtest2[deg] != 0x04) && (deg < 2*1024))
  {
    deg++;
    ck =  uart2_getc();
    while(ck < 0)
      ck = uart2_getc();
    sigtest2[deg] = ck;
  }
  mini_printf("msg len: %d\r\n", deg);
  if(deg < 2048)
    sigtest2[deg] = 0;
  tm0 = millis();
  if(ecdsa_verify(sig, My, sigtest2, deg, *curvedat))
    mini_printf("message verifies!\r\n");
  else
    mini_printf("message does not match original signed.\r\n");
  tm1 = millis();
  x = (tm1 - tm0) & 0xffffffff;
  mini_printf("ecdsa sign time: %u\r\n", x);

  goto start;
}

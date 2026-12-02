/************************************************************************
 *                                                                      *
 *   Input base curve security level.  Convert to Dabao readable        *
 *   data.                                                              *
 *                                                                      *
 *                         Author = Mike Rosing                         *
 *                          Date = 28 Nov. 2026                         *
 *                                                                      *
 *  modified 30 Nov. 2026 to use random bytes from Random.org to        *
 *  generate base points along with curves for ECCSYS in dabao code.    *
 ***********************************************************************/

#include "modulo.h"
#include "eliptic.h"
#include <math.h>
#include <string.h>
#include <stdint.h>

#define BIGNUMSZ 20

typedef struct
{
  uint32_t v[BIGNUMSZ];
  uint32_t len;
  uint32_t numbit;
} BIGNUM;

/* initialize a BIGNUM to zero */

void bigclear(BIGNUM *x)
{
  int32_t i;

  for(i=0; i<BIGNUMSZ; i++)
    x->v[i] = 0;
  x->len = 0;
  x->numbit = 0;
}

/*  convert mpz_t number to Dabao BIGNUM.  */

void tobig(BIGNUM *big, mpz_t num)
{
  int i;
  mpz_t qtnt, rmd, coef, mod;

  big->numbit = mpz_sizeinbase(num, 2);
  big->len = big->numbit >> 5;
  if(big->numbit & 0x1F)
    big->len++;
  for(i=0; i<BIGNUMSZ; i++)
    big->v[i] = 0;
  mpz_inits(mod, qtnt, rmd, coef, NULL);
  mpz_set_ui(mod,  1L << 32);

  mpz_set(qtnt, num);
  
  for(i=0; i<big->len; i++)
  {
    mpz_fdiv_qr(rmd, coef, qtnt, mod);
//    gmp_printf("qtnt %Zd rmd %Zd\n", qtnt, rmd);
    mpz_set(qtnt, rmd);
    big->v[i] = mpz_get_ui(coef);
  }
  mpz_clears(mod, qtnt, rmd, coef, NULL);
}
    
/* output BIGNUM in format Dabao can compile.
   buffer area should be really big - on the order of
   500 bytes for really large numbers.
   flag = 0 ends with ; \n
   flag = 1 ends with , \n
   flag = 2 ends with NULL
*/

char *bigtodabao(char *bufr, BIGNUM num, int flag)
{
  int i;
  char *plac;
  
  plac = bufr;
  sprintf(plac, "{.len=%d, .numbit=%d,\n\t", num.len, num.numbit);
  plac = bufr + strlen(bufr);
  
  for(i=0; i<num.len-1; i++)
  {
    sprintf(plac, ".v[%d]=%u, ", i, num.v[i]);
    plac = bufr + strlen(bufr);
    if(i && !(i%5))
    {
      sprintf(plac, "\n\t");
      plac += 2;
    }
  }
  sprintf(plac, ".v[%d]=%u}", i, num.v[i]);
  plac = bufr + strlen(bufr);
  if(!flag)
    sprintf(plac, ";\n");
  else if(flag == 1)
    sprintf(plac, ",\n");
  else
    return plac;
  plac += 2;
  return plac;
}

/* pull one of 8 curves for 128, 192 or 256 security level.
   Actual field size is twice security level.  See file
   primes.txt for source. From base_curves_all.c  */

void getbase(mpz_t z, int seclev, int num)
{

  if((num < 1) || (num > 8))
  {
    printf("prime choice range is 1..8\n");
    exit(-3);
  }
  if((seclev != 128) && (seclev != 192) && (seclev != 256))
  {
    printf("security choices are only 128, 192 or 256\n");
    exit(-4);
  }
  if(seclev == 128)
  {
    if(num == 1)
      mpz_init_set_str(z, "13800000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 2)
      mpz_init_set_str(z, "19C00000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 3)
      mpz_init_set_str(z, "10FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 4)
      mpz_init_set_str(z, "157FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 5)
      mpz_init_set_str(z, "15DFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 6)
      mpz_init_set_str(z, "2B000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 7)
      mpz_init_set_str(z, "24400000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 8)
      mpz_init_set_str(z, "35FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
  }
  else if(seclev == 192)
  {
    if(num == 1)
      mpz_init_set_str(z, "22FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 2)
      mpz_init_set_str(z, "17FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 3)
      mpz_init_set_str(z, "83FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 4)
      mpz_init_set_str(z, "95FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 5)
      mpz_init_set_str(z, "10C00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 6)
      mpz_init_set_str(z, "1A400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 7)
      mpz_init_set_str(z, "1D400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 8)
      mpz_init_set_str(z, "287FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
  }
  else
  {
    if(num == 1)
      mpz_init_set_str(z, "E20000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 2)
      mpz_init_set_str(z, "CA00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 3)
      mpz_init_set_str(z, "12A00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 4)
      mpz_init_set_str(z, "15BFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 5)
      mpz_init_set_str(z, "139FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 6)
      mpz_init_set_str(z, "18DFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
    else if(num == 7)
      mpz_init_set_str(z, "22800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", 16);
    else if(num == 8)
      mpz_init_set_str(z, "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 16);
  }
}

int main(int argc, char *argv[])
{
  FILE *bse, *dbo, *rnd;
  long i, j, k, fnum, sec, xlen;
  mpz_t r, q, crdE, a4, a6, x;
  unsigned char *bufr, *ptr, filename[256], *rndbuf;
  BIGNUM var;
  POINT P1, P2;
  CURVE E;
  
  if(argc < 2)
  {
    printf("Use: ./basetodabao <security level>\n");
    exit(-1);
  }
  sec = atoi(argv[1]);
  sprintf(filename, "ecc_prime_%03ld_curve.dabao", sec);
  dbo = fopen(filename, "w");
  mpz_inits(r, crdE, a4, a6, x, NULL);
  mpz_set_ui(a4, 1);
  bufr = (unsigned char*)malloc(128*1024);
  for(i=0; i<128*1024; i++)
    bufr[i] = 0;
  ptr = bufr;
  mseed(456321789);
  
/* read in random data for this security level */

  rndbuf = (unsigned char*)malloc(1024);
  sprintf(filename, "RandomNumbers.%ld", sec);
  rnd = fopen(filename, "r");
  if(!rnd)
  {
    printf("can't find %s\n", filename);
    exit(-3);
  }
  if(sec == 128)
  {
    fread(rndbuf, 1, 264, rnd);
    xlen = 33;
  }
  else if(sec == 192)
  {
    fread(rndbuf, 1, 400, rnd);
    xlen = 50;
  }
  else
  {
    fread(rndbuf, 1, 528, rnd);
    xlen = 66;
  }
  fclose(rnd);
  curve_init(&E);
  point_init(&P1);
  point_init(&P2);
  for(fnum=1; fnum<9; fnum++)
  {
    sprintf(filename, "curves_%03ld_%ld.saved", sec, fnum);
    bse = fopen(filename, "r");
    if(!bse)
    {
      printf("can't find file %s\n", filename);
      exit(-2);
    }

/* read in data from file */

    gmp_fscanf(bse, "%ld %Zx %ld %Zx", &k, a6, &j, crdE);
    fclose(bse);
    getbase(q, sec, fnum);
    minit(q);
    
/* convert results into C constants for Dabao chip code */

    sprintf(ptr, "ECCSYS curve_%03ld_%ld = {\n", sec, fnum);
    ptr += 23;
  
    sprintf(ptr, "\t.r=");
    ptr += 4;
    bigclear(&var);
    tobig(&var, crdE);
    ptr = bigtodabao(ptr, var, 1);
    sprintf(ptr, "\t.q=");
    ptr += 4;
    bigclear(&var);
    tobig(&var, q);
    ptr = bigtodabao(ptr, var, 1);
  
    sprintf(ptr, "\t.E={.a4=");
    ptr += 9;
    bigclear(&var);
    tobig(&var, a4);
    ptr = bigtodabao(ptr, var, 1);
    mpz_set(E.a4, a4);
    sprintf(ptr, "\t.a6=");
    ptr += 5;
    bigclear(&var);
    tobig(&var, a6);
    ptr = bigtodabao(ptr, var, 2);
    mpz_set(E.a6, a6);
    sprintf(ptr, "},\n");
    ptr += 3;
    mpz_import(x, xlen, -1, 1, 0, 0, &rndbuf[fnum*xlen]);
    gmp_printf("x: %Zd \n", x);
    gmp_printf("E.a4: %Zd\n", E.a4);
    gmp_printf("E.a6: %Zd\n", E.a6);
    elptic_embed(&P1, &P2, x, E);
    point_printf("P1:", P1);
    sprintf(ptr, "\t.P1={.x=");
    ptr += 9;
    bigclear(&var);
    tobig(&var, P1.x);
    ptr = bigtodabao(ptr, var, 1);
    sprintf(ptr, "\t.y=");
    ptr += 4;
    bigclear(&var);
    tobig(&var, P1.y);
    ptr = bigtodabao(ptr, var, 2);
    sprintf(ptr, "}\n\t};\n");
    ptr += 6;
  }
  j = ptr - bufr;
  fwrite(bufr, 1, j, dbo);
  fclose(dbo);
  mpz_clears(q, r, crdE, a4, a6, x, NULL);
  point_clear(&P2);
  point_clear(&P1);
  curve_clear(&E);
}
  

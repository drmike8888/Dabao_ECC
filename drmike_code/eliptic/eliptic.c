/****************************************************************
 *                                                              *
 *    Routines to compute point addition and multiplication     *
 *    over an elliptic curve on finite field.  Embedding points *
 *    on curve and other utilities included.  Routines are      *
 *    security focused rather than efficiency focused.          *
 *                                                              *
 ***************************************************************/

#include "../modfunc/modfunc.h"
#include "eliptic.h"

/*  structure initialization routines  */

/* void point_clear(POINT *P) */
/* { */
/*   bigclear(&P->x); */
/*   bigclear(&P->y); */
/* } */

/* void curve_clear(CURVE *E) */
/* { */
/*   bigclear(&E->a4); */
/*   bigclear(&E->a6); */
/* } */

/*  duplicate a point  */

void point_copy(POINT *R, POINT P)
{
  bigcopy(&R->x, P.x);
  bigcopy(&R->y, P.y);
}

/*  test if point is at infinity.  Since all our curves
    have a6 != 0, the point (0, 0) never happens - use
    that as point at infinity. Return 1 if at infinity,
    0 otherwise.
*/

int test_point(POINT P)
{
  /* bigprint("P.x:", P.x); */
  /* bigprint("P.y:", P.y); */
  if(iszero(P.x) && iszero(P.y))
    return 1;
  return 0;
}

/*  output x, y values of a point.  Enter with string for label.  */

void point_printf(char *str, POINT P)
{
  char numstrg[MAXWORD*8+2];
  uint32_t bcd[MAXWORD], i;

  mini_printf("%s ", str);
  for(i=P.x.len; i<BIGNUMSZ; i++)    // clear upper bits - not really needed?
    P.x.v[i] = 0;
  for(i=0; i<MAXWORD*8; i++)
    numstrg[i] = 0;
  hex2bcd(bcd, P.x.v);
  bcd2ascii(numstrg, bcd);
  if(P.x.numbit < 300)
    mini_printf("(%s ", numstrg);
  else
  {
    mini_printf("(");
    i = 0;
    while((i < 100) && numstrg[i])
    {
      mini_printf("%c", numstrg[i]);
      i++;
    }
    if(numstrg[i])
      mini_printf("\r\n%s,\r\n", &numstrg[i]);
    else
      mini_printf(",\r\n");
  }

  for(i=P.y.len; i<BIGNUMSZ; i++)    // clear upper bits - not really needed?
    P.y.v[i] = 0;
  for(i=0; i<MAXWORD*8; i++)
    numstrg[i] = 0;
  hex2bcd(bcd, P.y.v);
  bcd2ascii(numstrg, bcd);
  if(P.y.numbit < 300)
    mini_printf("%s)\r\n", numstrg);
  else
  {
    i = 0;
    while((i < 100) && numstrg[i])
    {
      mini_printf("%c", numstrg[i]);
      i++;
    }
    if(numstrg[i])
      mini_printf("\r\n%s)\r\n", &numstrg[i]);
    else
      mini_printf(")\r\n");
  }
}

/*  compute RHS of elliptic curve equation
      f(x) = x^3 + a4*x + a6
    Enter with x and curve parameters
    Return f(x) value (which should already be initialzied)
*/

void fofx(BIGNUM *f, BIGNUM x, CURVE E)
{
  BIGNUM t1, t2;

  mod_mul(&t1, x, x);
  mod_mul(&t1, t1, x);
  mod_mul(&t2, E.a4, x);
  mod_add(f, t1, t2);
  mod_add(f, *f, E.a6);
}

/*  embed random value onto a curve.
    Enter with value x, and curve E.  Increments x (mod p)
    by 1 until point found on curve.
    Returns 2 points, first one with smaller y value.
*/

void elptic_embed(POINT *P1, POINT *P2, BIGNUM x, CURVE E)
{
  BIGNUM f, one;
  int done;

  itobig(&one, 1);
  bigcopy(&P1->x, x);
  done = 0;
  while(!done)
  {
    fofx(&f, P1->x, E);
    if(lgndr(f) > 0)
      done = 1;
    else
      mod_add(&P1->x, P1->x, one);
  }
  bigcopy(&P2->x, P1->x);
  mod_sqrt(&P1->y, f);
  bigcopy(&P2->y, P1->y);
  mod_neg(&P2->y);
  done = bigcmp(P2->y, P1->y);
  if(done < 0)
  {
    bigcopy(&f, P2->y);
    bigcopy(&P2->y, P1->y);
    bigcopy(&P1->y, f);
  }
}

/*  perform R = P + Q using "side channel proof" form.
    This routine is used for both addition and doubling.
    Enter with points P and Q.  
    Returns point R (space should already be initialized)
*/

void elptic_sum(POINT *R, POINT P, POINT Q, CURVE E)
{
  BIGNUM lmbda, ltp, lbt, t1, t2, t3;
  POINT rslt;
  
/*  see if either input is point at infinity  */

  if(test_point(P))
  {
    point_copy(R, Q);
    return;
  }
  if(test_point(Q))
  {
    point_copy(R, P);
    return;
  }

/*  compute lambda using general form  */

  mod_mul(&t1, P.x, P.x);      // x1*x1
  mod_mul(&t2, P.x, Q.x);      // x1*x2
  mod_mul(&t3, Q.x, Q.x);      // x2*x2
  mod_add(&ltp, t1, t2);
  mod_add(&ltp, ltp, t3);
  mod_add(&ltp, ltp, E.a4);    // summed
  mod_add(&lbt, P.y, Q.y);     // y1 + y2
  if(iszero(lbt))              // if(P = - Q)
  {
    mod_sub(&lbt, Q.x, P.x);   // x2 - x1
    if(iszero(lbt))            // Really P == -Q?
    {
      itobig(&R->x, 0);        // return point at infinity
      itobig(&R->y, 0);
      return;
    }
    mod_sub(&ltp, Q.y, P.y);   // y2 - y1
  }
  mod_div(&lmbda, ltp, lbt);

/*  finally compute resulting point  */

  mod_mul(&t1, lmbda, lmbda);   // lambda^2
  mod_add(&t2, P.x, Q.x);       // x1 + x2
  mod_sub(&rslt.x, t1, t2);     // x3 = difference | lmda^2 - x1 - x2
  mod_sub(&t1, P.x, rslt.x);    // x1 - x3
  mod_mul(&t2, t1, lmbda);      // *lambda | lmda(x1 - x3)
  mod_sub(&rslt.y, t2, P.y);    // - y1  | lmda(x1 - x3) - y1
  point_copy(R, rslt);
}

/*  Elliptic curve point multiplication Q = k*P  
    Enter with pre-initialzed storage Q
    point P, constant k and curve E.
*/

void elptic_mul(POINT *Q, POINT P, BIGNUM k, CURVE E)
{
  int bit, j;
  POINT R;

  point_copy(&R, P);
  j = k.numbit - 2;
  while(j >= 0)
  {
    elptic_sum(&R, R, R, E);
    bit = bigtstbit(k, j);
    if(bit)
      elptic_sum(&R, R, P, E);
    j--;
  }
  point_copy(Q, R);
}

/*  create a random point on a curve.
    Enter with place for point to go 
    and curve to put it on.
*/

void point_rand(POINT *P, CURVE E)
{
  BIGNUM r;
  POINT mP;
  
  mod_rand(&r);
  if(r.v[0] & 1)
    elptic_embed(P, &mP, r, E);
  else
    elptic_embed(&mP, P, r, E);
}

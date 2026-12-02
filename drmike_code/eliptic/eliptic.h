/********************************************************
 *                                                      *
 *    Use PKE to compute elliptic curve addition and    *
 *    multiplication.  Set up basic structures to make  *
 *    this easy to follow.                              *
 *                                                      *
 *******************************************************/

#ifndef ELIPTIC_H
#define ELIPTIC_H

typedef struct
{
  BIGNUM   x;
  BIGNUM   y;
}POINT;

typedef struct
{
  BIGNUM  a4;
  BIGNUM  a6;
}CURVE;

/* void point_clear(POINT *P); */
/* void curve_clear(CURVE *E); */
void point_copy(POINT *R, POINT P);
int test_point(POINT P);
void fofx(BIGNUM *f, BIGNUM x, CURVE E);
void elptic_sum(POINT *R, POINT P, POINT Q, CURVE E);
void elptic_embed(POINT *P1, POINT *P2, BIGNUM x, CURVE E);
void point_printf(char *str, POINT P);
void elptic_mul(POINT *Q, POINT P, BIGNUM k, CURVE E);
void point_rand(POINT *P, CURVE E);

#endif

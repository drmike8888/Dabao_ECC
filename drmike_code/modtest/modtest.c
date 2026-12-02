/*******************************************************************
 *                                                                 *
 *    Begin to understand how Dabao chip does modular math using   *
 *    riscv processor as interface.  Copied from daric-sdk.        *
 *                                                                 *
 *                  Author = Mike Rosing                           *
 *                   Date = 23 Oct. 2026                           *
 *                                                                 *
 ******************************************************************/

#include <bao.h>
#include "../daric-sdk/auth.h"
#include "../daric-sdk/address.h"
#include "../clocks/clock.h"
#include "../modfunc/modfunc.h"
#include <hardware/pke.h>
#include <string.h>

void dumpke(void);
void dumpctl(void);
void dumpsys(void);

#define haltandcatchfire  {while(1){}}

uint8_t buffer[256];  // debug numbers
  
/* dump pke registers */

void dumpke(void)
{
  mini_printf("crfunc: %x\r\n", REG_SCE_PKE_CRFUNC);
  mini_printf("ar:     %x\r\n", REG_SCE_PKE_AR);
  mini_printf("srmfsm: %x\r\n", REG_SCE_PKE_SRMFSM);
  mini_printf("fr:     %x\r\n", REG_SCE_PKE_FR);
  mini_printf("optnw:  %x\r\n", REG_SCE_PKE_OPTNW);
  mini_printf("optew:  %x\r\n", REG_SCE_PKE_OPTEW );
  mini_printf("optrw:  %x\r\n", REG_SCE_PKE_OPTRW);
  mini_printf("optltx: %x\r\n", REG_SCE_PKE_OPTLTX);
  mini_printf("optmask %x\r\n", REG_SCE_PKE_OPTMASK);
  mini_printf("mimmcr: %x\r\n", REG_SCE_PKE_MIMMCR);
  mini_printf("pcon:   %x\r\n", REG_SCE_PKE_PCON);
  mini_printf("pib0:   %x\r\n", REG_SCE_PKE_PIB0);
  mini_printf("pib1:   %x\r\n", REG_SCE_PKE_PIB1);
  mini_printf("pkb:    %x\r\n", REG_SCE_PKE_PKB);
  mini_printf("pob:    %x\r\n", REG_SCE_PKE_POB);
  mini_printf("\r\n");
}

/* dump control registers */

void dumpctl(void)
{
  mini_printf("scemode:  %x\r\n", REG_SCE_CTRL_SCEMODE);
  mini_printf("subclken: %x\r\n", REG_SCE_CTRL_SUBCLKEN);
  mini_printf("ahbsopt:  %x\r\n", REG_SCE_CTRL_AHBSOPT);
  mini_printf("busysr:   %x\r\n", REG_SCE_CTRL_BUSYSR);
  mini_printf("donefr:   %x\r\n", REG_SCE_CTRL_DONEFR);
  mini_printf("errfr:    %x\r\n", REG_SCE_CTRL_ERRFR );
  mini_printf("resetram: %x\r\n", REG_SCE_CTRL_RESETRAM);
  mini_printf("tickcyc:  %x\r\n", REG_SCE_CTRL_TICKCYC);
  mini_printf("tickcnt:  %x\r\n", REG_SCE_CTRL_TICKCNT);
  mini_printf("fifoen:   %x\r\n", REG_SCE_CTRL_FIFOEN);
  mini_printf("fifoclr:  %x\r\n", REG_SCE_CTRL_FIFOCLR);
  mini_printf("fifo 0:   %x\r\n", REG_SCE_CTRL_FIFOCNT0);
  mini_printf("fifo 1:   %x\r\n", REG_SCE_CTRL_FIFOCNT1);
  mini_printf("fifo 2:   %x\r\n", REG_SCE_CTRL_FIFOCNT2);
  mini_printf("fifo 3:   %x\r\n", REG_SCE_CTRL_FIFOCNT3);
  mini_printf("fifo 4:   %x\r\n", REG_SCE_CTRL_FIFOCNT4);
  mini_printf("fifo 5:   %x\r\n", REG_SCE_CTRL_FIFOCNT5);
  mini_printf("\r\n");
}

/* dump system control registers */

void dumpsys(void)
{

  mini_printf("cgusec: %x\r\n", SYSCTL_CGUSEC);
  mini_printf("cgulp: %x\r\n", SYSCTL_CGULP);

  mini_printf("cgusel0: %x\r\n", SYSCTL_CGUSEL0);
  mini_printf("fdfclk: %x\r\n", SYSCTL_FDFCLK);
  mini_printf("fdaclk: %x\r\n", SYSCTL_FDACLK);
  mini_printf("fdhclk: %x\r\n", SYSCTL_FDHCLK);
  mini_printf("fdiclk: %x\r\n", SYSCTL_FDICLK);
  mini_printf("fdpclk: %x\r\n", SYSCTL_FDPCLK);

  mini_printf("fdaoclk: %x\r\n", SYSCTL_FDAOCLK);
  mini_printf("cguset: %x\r\n", SYSCTL_CGUSET);
  mini_printf("cgusel1: %x\r\n", SYSCTL_CGUSEL1);

  mini_printf("fdpke: %x\r\n", SYSCTL_FDPKE);
  mini_printf("fdaoram: %x\r\n", SYSCTL_FDAORAM);
  mini_printf("fdper: %x\r\n", SYSCTL_FDPER);
  mini_printf("cgufsfreq0: %x\r\n", SYSCTL_CGUFSFREQ0);
  mini_printf("cgufsfreq1: %x\r\n", SYSCTL_CGUFSFREQ1);
  mini_printf("cgufsfreq2: %x\r\n", SYSCTL_CGUFSFREQ2);
  mini_printf("cgufsfreq3: %x\r\n", SYSCTL_CGUFSFREQ3);
  mini_printf("cgufsvld: %x\r\n", SYSCTL_CGUFSVLD);
  mini_printf("cgufscr: %x\r\n", SYSCTL_CGUFSCR);

  mini_printf("cguaclkgr: %x\r\n", SYSCTL_CGUACLKGR);
  mini_printf("cguhclkgr: %x\r\n", SYSCTL_CGUHCLKGR);
  mini_printf("cguiclkgr: %x\r\n", SYSCTL_CGUICLKGR);
  mini_printf("cgupclkgr: %x\r\n", SYSCTL_CGUPCLKGR);

  mini_printf("ipcar: %x\r\n", SYSCTL_IPCAR);
  mini_printf("ipcen: %x\r\n", SYSCTL_IPCEN);
  mini_printf("ipclpen: %x\r\n", SYSCTL_IPCLPEN);
  mini_printf("ipcosc: %x\r\n", SYSCTL_IPCOSC);
  mini_printf("ipcpll_mn: %x\r\n", SYSCTL_IPCPLL_MN);
  mini_printf("ipcpll_f: %x\r\n", SYSCTL_IPCPLL_F);
  mini_printf("ipcpll_q: %x\r\n", SYSCTL_IPCPLL_Q);
  mini_printf("ipccr: %x\r\n", SYSCTL_IPCCR);
  mini_printf("\r\n");
}

void testmodp(BIGNUM prm)
{
  BIGNUM a, b, c, d, e, f, g;
  BIGNUM h, m, n, p, s, w, v, x;
  int32_t tst;
  
  mini_printf("test large primes with\r\n");
  bigprint("prime =", prm);
  setbase(prm);
  setprime(0);

  bigclear(&x);
  bigclear(&a);
  bigclear(&b);
  bigclear(&c);
  bigclear(&d);
  bigclear(&e);
  bigclear(&f);
  bigclear(&g);
  bigclear(&h);
  bigclear(&m);
  bigclear(&n);
  bigclear(&p);
  bigclear(&s);
  bigclear(&w);
  bigclear(&v);

  mod_rand(&x);
  bigprint("x=", x);
  tst = lgndr(x);
  mini_printf("L(x|p)=%d\r\n", tst);
  if(mod_sqrt(&g, x) > 0)
    bigprint("sqrt(x)=", g);
    
  mod_rand(&a);
  bigprint("a=", a);
  tst = lgndr(a);
  mini_printf("L(x|p)=%d\r\n", tst);
  if(mod_sqrt(&h, a) > 0)
    bigprint("sqrt(a)=", h);
  
  tst = bigcmp(a, x);
  mini_printf("a : x => %d\r\n", tst);
  tst = bigcmp(a, a);
  mini_printf("a : a => %d\r\n", tst);
  mod_rand(&b);
  bigprint("b=", b);
  mod_powi(&c, b, -3);
  bigprint("b^-3=", c);
  mod_rand(&d);
  bigprint("d=", d);
  mod_powi(&e, d, 7);
  bigprint("d^7=", e);
}

int main(void)
{
//  uint32_t buf[4];
  int32_t i;
  BIGNUM a, b, c, prm, d, e, f;
//  BIGNUM h, m, n, s, x;
  
  bao_init();
  setpkeclk(); 

/* prime = 9*2^63 + 1  */

  bigclear(&prm);
  prm.v[0] = 1;
  prm.v[1] = 0x80000000;
  prm.v[2] = 4;
  prm.len = 3;
  prm.numbit = 67;
  testmodp(prm);

  mini_printf("test large primes\r\n");
  bigclear(&a);
  bigclear(&b);
  bigclear(&c);
  bigclear(&d);
  bigclear(&e);
  bigclear(&f);
  bigclear(&prm);
  
  /* q=0x5D22F015B3BF351569B25C2C417395FEC9F38CB3BF2E8A890AF19C61ADD6171EBC7A4138568FC42C01 */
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
  testmodp(prm);
  setbase(prm);

  /* r=0x720299AFEAC0ED4D8CCACC995C0081691A123AB342DBC235EE42356979E0A5680D */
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
  testmodp(f);
  setgroup(f);
  haltandcatchfire
}


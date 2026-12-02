/************************************************************************
 *                                                                      *
 *    Change default clock system to turn on PKE clock at 174 MHz.      *
 *    Copied from system_daric.c and modified for RISCV.                *
 *                                                                      *
 *                  Author = Mike Rosing                                *
 *                   Date = 3 Nov. 2026                                 *
 *                                                                      *
 ***********************************************************************/

#include <bao.h>
#include "../daric-sdk/auth.h"
#include "../daric-sdk/address.h"

/*  set clock source to clksys.  After boot this should be XTAL.  */

void setclksys(void)
{
  SYSCTL_CGUSEL0 = 0;         // clksys -> clktop and clkpketop
  memory_fence();
  SYSCTL_CGUSET = 0x32;       // commit change
  memory_fence();
}

/*  set clock source to PLL.  Make sure PLL is not asleep before calling */

void setclkpll(void)
{
  SYSCTL_CGUSEL0 = 1;         // PLL -> clktop and clkpketop
  memory_fence();
  SYSCTL_CGUSET = 0x32;       // commit change
  memory_fence();
}

/* change PLL registers so PKE can run at correct speed */

void setpkeclk(void)
{
  setclksys();                 // switch from PLL to fixed clock
  SYSCTL_IPCLPEN |= 2;         // put PLL to sleep
  memory_fence();
  SYSCTL_IPCAR = 0x32;         // commit change PLL off
  memory_fence();
  SYSCTL_IPCPLL_Q = 0x2320;    // 0_q0 = 1, 0_q1 = 3, 1_q0 = 4, 1_q1 = 3
  memory_fence();              // so 696 MHz clktop, 174 MHz clkpke
  SYSCTL_IPCAR = 0x32;         // commit change PLL_Q
  memory_fence();
  SYSCTL_IPCLPEN &= ~2;        // turn PLL on
  memory_fence();
  SYSCTL_IPCAR = 0x32;         // commit change PLL on
  memory_fence();

/* give PLL time to stabilize  */

  for (uint32_t i = 0; i < 1024; i++)
  {
   delay_us(100);
  }
  setclkpll();                  // switch back to PLL
}


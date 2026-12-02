/****************************************************************************************
 *                                                                                      *
 *    Copy darik-sdk addresses into auth.h format.  daric code uses pointers to a       *
 *    structure rather than fixed address.  Just make things consistent for readability.*
 *                                                                                      *
 *                             Author = Mike Rosing                                     *
 *                             Date = 26 Oct. 2026                                      *
 *                                                                                      *
 ***************************************************************************************/

#ifndef __ADDRESS_H__
#define __ADDRESS_H__

#define SYSCTL_BASE_ADDR  0x40040000

#define    SYSCTL_CGUSEC (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0000))
#define    SYSCTL_CGULP (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0004))

#define    SYSCTL_CGUSEL0 (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0010))
#define    SYSCTL_FDFCLK (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0014))
#define    SYSCTL_FDACLK (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0018))
#define    SYSCTL_FDHCLK (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x001c))
#define    SYSCTL_FDICLK (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0020))
#define    SYSCTL_FDPCLK (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0024))

#define    SYSCTL_FDAOCLK (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0028))
#define    SYSCTL_CGUSET (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x002c))
#define    SYSCTL_CGUSEL1 (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0030))

#define    SYSCTL_FDPKE (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0034))
#define    SYSCTL_FDAORAM (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0038))
#define    SYSCTL_FDPER (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x003c))
#define    SYSCTL_CGUFSFREQ0 (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0040))
#define    SYSCTL_CGUFSFREQ1 (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0044))
#define    SYSCTL_CGUFSFREQ2 (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0048))
#define    SYSCTL_CGUFSFREQ3 (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x004c))
#define    SYSCTL_CGUFSVLD (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0050))
#define    SYSCTL_CGUFSCR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0054))

#define    SYSCTL_CGUACLKGR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0060))
#define    SYSCTL_CGUHCLKGR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0064))
#define    SYSCTL_CGUICLKGR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0068))
#define    SYSCTL_CGUPCLKGR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x006c))

#define    SYSCTL_IPCAR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0090))
#define    SYSCTL_IPCEN (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0094))
#define    SYSCTL_IPCLPEN (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x0098))
#define    SYSCTL_IPCOSC (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x009C))
#define    SYSCTL_IPCPLL_MN (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x00A0))
#define    SYSCTL_IPCPLL_F (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x00A4))
#define    SYSCTL_IPCPLL_Q (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x00A8))
#define    SYSCTL_IPCCR (*(volatile uint32_t *)(SYSCTL_BASE_ADDR + 0x00AC))

#endif

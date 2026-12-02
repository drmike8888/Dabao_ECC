/*******************************************************************************
 *                                                                             *
 *    Use dabao-sdk to read input from UART.  deterine what it means using     *
 *    separate routines rather than real scanf.                                *
 *                                                                             *
 *                           Author = Mike Rosing                              *
 *                            Date = 21 Nov. 2026                              *
 *                                                                             *
 ******************************************************************************/

#include <bao.h>
#include "io.h"

static char inbuf[68];

/*  input a string of characters up to end of line
    max number of chars is 64. */
char *getline(void)
{
  int i, get;

  for(i=0; i<68; i++)
    inbuf[i] = 0;
  i = 0;
  get = uart2_getc();
  while(get < 0)
    get = uart2_getc();
  inbuf[i] = get;
  uart2_putc(get);
  while((inbuf[i] != '\r') && (i < 64))
  {
    i++;
    get = uart2_getc();
    while(get < 0)
    get = uart2_getc();
    inbuf[i] = get;
    uart2_putc(get);
  }
  inbuf[i] = 0;
  return inbuf;
}

/* convert input buffer to an integer
   skips leading blanks, ends when non digit
   or null found.
*/

int32_t getnum(void)
{
  int i, n, sign, j;

  i = 0;
  while((inbuf[i] == ' ') || (inbuf[i] == '\t'))
    i++;
  sign = 0;
  if(inbuf[i] == '-')
  {
    sign = 1;
    i++;
  }
  else if(inbuf[i] == '+')
    i++;
  n = 0;
  j = 0;
  while((inbuf[i] >= '0') && (inbuf[i] <= '9') && (j<10))
  {
    n *= 10;
    n += inbuf[i] & 0x0F;
    i++;
    j++;
  }
  if(sign)
    n = -n;
  return n;
}

/* combine above routines with and output string */

int32_t scanum(char *str)
{
  mini_printf("%s", str);
  getline();
  mini_printf("\r\n");
  return getnum();
}

/* Returns the received byte, or -1 if nothing has arrived.
   Copied from Dabao book.  */

int uart2_getc(void)
{
  if (UART2_VALID & 1) {
    return (int)(UART2_DATA & 0xFF);
  }
  return -1;
}

/* copied from chapter 4 Dabao book */

#define TX_BUF_SIZE      256

/* This buffer MUST be in IFRAM */
static uint8_t uart_tx_buf[TX_BUF_SIZE]
   __attribute__((section(".dma_buffers")));

static void uart2_send(const uint8_t *data, uint32_t len) {
  while (len > 0) {
    uint32_t chunk = (len > TX_BUF_SIZE) ? TX_BUF_SIZE : len;
    for (uint32_t i = 0; i < chunk; i++)
      uart_tx_buf[i] = data[i];

    while (UART2_TX_CFG & (1 << 4)) { }
    while (UART2_STATUS & (1 << 0)) { }

    UART2_TX_SADDR = (uint32_t)uart_tx_buf;
    UART2_TX_SIZE = chunk;
    UART2_TX_CFG = (1 << 4); /* EN: start */
    __asm__ volatile ("fence" ::: "memory");

    while (UART2_TX_CFG & (1 << 4)) { }
    while (UART2_STATUS & (1 << 0)) { }
    data += chunk;
    len -= chunk;
  }
}

void uart2_putc(uint8_t c) {
  uart2_send(&c, 1);
}

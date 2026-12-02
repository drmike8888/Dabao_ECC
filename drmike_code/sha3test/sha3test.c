/*****************************************************************************
 *                                                                           *
 *      SHA3 is the same as Kangaroo12 which was used in ECC book protocols. *
 *      see if it works on dabao chip - rtl says it should.                  *
 *                                                                           *
 *                        Author = Mike Rosing                               *
 *                         Date = 28 Nov. 2026                               *
 *                                                                           *
 ****************************************************************************/

#include "../clocks/clock.h"
#include <bao.h>
#include "../base_protocols/sha3.h"

void main(void)
{
  uint8_t  in[64], out[64];
  uint32_t inlen, outlen, i;

  bao_init();
  setpkeclk(); 
  for(i=0; i<64; i++)
  {
    in[i] = 0;
    out[i] = 0;
  }
//  210f7b00bf8b4337b42450c721c3f781256359d208733846b97c0a4b7b044c38dbb219
  /* inlen = 2; */
  /* in[0] = 0xd4; */
  /* in[1] = 0x77; */
  inlen = 35;
  in[0] = 0x21;
  in[1] = 0x0f;
  in[2] = 0x7b;
  in[3] = 0x00;
  in[4] = 0xbf;
  in[5] = 0x8b;
  in[6] = 0x43;
  in[7] = 0x37;
  in[8] = 0xb4;
  in[9] = 0x24;
  in[10] = 0x50;
  in[11] = 0xc7;
  in[12] = 0x21;
  in[13] = 0xc3;
  in[14] = 0xf7;
  in[15] = 0x81;
  in[16] = 0x25;
  in[17] = 0x63;
  in[18] = 0x59;
  in[19] = 0xd2;
  in[20] = 0x08;
  in[21] = 0x73;
  in[22] = 0x38;
  in[23] = 0x46;
  in[24] = 0xb9;
  in[25] = 0x7c;
  in[26] = 0x0a;
  in[27] = 0x4b;
  in[28] = 0x7b;
  in[29] = 0x04;
  in[30] = 0x4c;
  in[31] = 0x38;
  in[32] = 0xdb;
  in[33] = 0xb2;
  in[34] = 0x19;
  outlen = 32;

  mini_printf("call sha3\r\n");
  sha3(in, inlen, out, outlen);
  for(i=0; i<32; i++)
    mini_printf("%x ", in[i]);
  mini_printf("\r\n");
  for(i=0; i<outlen; i++)
    mini_printf("%x ", out[i]);
  mini_printf("\r\n");

  while (1) {
    __asm__ volatile ("wfi");
  }
}  

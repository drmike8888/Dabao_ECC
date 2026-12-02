/* UART2 registers */
#define UART2_BASE       0x50103000UL
#define UART2_TX_SADDR   (*(volatile uint32_t *)(UART2_BASE + 0x10))
#define UART2_TX_SIZE    (*(volatile uint32_t *)(UART2_BASE + 0x14))
#define UART2_TX_CFG     (*(volatile uint32_t *)(UART2_BASE + 0x18))
#define UART2_STATUS     (*(volatile uint32_t *)(UART2_BASE + 0x20))
#define UART2_SETUP      (*(volatile uint32_t *)(UART2_BASE + 0x24))
#define UART2_VALID      (*(volatile uint32_t *)(UART2_BASE + 0x30))
#define UART2_DATA       (*(volatile uint32_t *)(UART2_BASE + 0x34))

/*  minimal input from UART2. Reads in 64 characters max to local buffer.
 *  returns with newline replaced with null.
 */
char *getline(void);

/* convert input buffer to 32 bit signed integer.
   leading blanks ignored, 10 digits max after +/- sign */

int32_t getenum(void);

/* combine above routines with and output string */

int32_t scanum(char *str);

/* get character from uart using fifo */

int uart2_getc(void);

void uart2_putc(uint8_t c);

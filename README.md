# Dabao_ECC
Elliptic curve cryptographic routines for Dabao_sdk bare metal.  Includes prime order curves for 128, 192 and 256 bit security levels with 8 curves at each level.  Key generation, Diffie-Hellman, MQV and ECDSA using Dabao hardware PKE and ALU sections for math and SHA3 hash function.

This is a fork of Dabao-sdk by armstrongsubero (visit Discord Baochip/c-side channel). A few changes are in the src directory including keeping a 1 M baud UART for boot and communications.  See https://github.com/ArmstrongSubero/dabao-sdk for more details. To really understand what is happening I strongly advise getting [The Dabao Book](https://payhip.com/b/EwSZv).

You also will need to get https://github.com/xpack-dev-tools/riscv-none-elf-gcc-xpack and place it in the Dabao_ECC directory because this is the cross compiler.

At the top level of the Dabao_ECC directory, use ```./bao.sh build base_ptest``` to compile and link the example test program.  Download the code to the Dabao chip using ```./bao.sh flash /dev/ttyACM0 base_ptest``` (or what ever the correct USB port is on your machine).

This test includes prime order curves in the files base_protocols/ecc_prime_*_curve.dabao.  These were created using software from [Elliptic Curve Cryptography for Developers chapter 6](https://github.com/drmike8888/Elliptic-curve-pairings/tree/main/Chapter6) and then converted to the BIGNUM format used in the code with program basetodabao2.c.  

The "my side" private key for the test was just "test", and the "other side" key was "xtest".  Running on the dabao chip I found these timings:
```Summary:
level      process               time
128        key generation        2.2 sec
           Diffie-Helmann        2.2 sec
           MQV                   3.4 sec
           ECDSA sign            2.2 sec
           ECDSA verify          4.6 sec

192	       key generation        3.5 sec
           Diffie-Helmann        3.5 sec
           MQV                   5.4 sec
           ECDSA sign            3.5 sec
           ECDSA verify          7.1 sec
	   
256	       key generation        5.3 sec
           Diffie-Helmann        5.3 sec
           MQV                   8.2 sec
           ECDSA sign            5.4 sec
           ECDSA verify         10.8 sec```

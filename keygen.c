#include <stdio.h>
#include <stdlib.h>
#include <time.h>

int main(int argc, char *argv[])
{
    // if number of params != 2...
    if (argc != 2) {
        fprintf(stderr, "Usage: keygen <keylength>\n");
        return 1;
    }

    // convert asci to int.
    int length = atoi(argv[1]);

    // validate int is valid.
    if (length <= 0) {
        fprintf(stderr, "Invalid key length\n");
        return 1;
    }
    
    // srand to create random number
    srand(time(NULL));

    // use random number to create key with modulo 27
   for (int i = 0; i < length; i++) {
        int r = rand() % 27;

        char c = (r == 26) ? ' ' : 'A' + r;

        if (putchar(c) == EOF) {
            perror("Output error");
            return 1;
        }
    }

    if (putchar('\n') == EOF) {
        perror("Output error");
        return 1;
    }

    return 0;
}
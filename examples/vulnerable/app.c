#include <stdlib.h>

void run(char *cmd) {
    system(cmd);
}

int main(int argc, char **argv) {
    system(argv[1]);
    return 0;
}

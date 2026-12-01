#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static struct termios original;

static void restore_terminal(void)
{
    tcsetattr(STDIN_FILENO, TCSANOW, &original);
}

int main(int argc, char **argv)
{
    if (argc != 2 || tcgetattr(STDIN_FILENO, &original) != 0 ||
        atexit(restore_terminal) != 0) {
        return EXIT_FAILURE;
    }
    FILE *recording = fopen(argv[1], "wb");
    if (recording == NULL) {
        return EXIT_FAILURE;
    }
    struct termios mode = original;
    cfmakeraw(&mode);
    if (tcsetattr(STDIN_FILENO, TCSANOW, &mode) != 0) {
        fclose(recording);
        return EXIT_FAILURE;
    }
    fputs("\033[?1049h\033[?1000h\033[?1002h\033[?1003h\033[?1006h"
          "\033[2J\033[3;1HAGENTWORD remainder\033[5;1HAGENT_READY", stdout);
    fflush(stdout);

    char chunk[256];
    ssize_t length;
    while ((length = read(STDIN_FILENO, chunk, sizeof chunk)) > 0) {
        if (memchr(chunk, 'q', (size_t)length) != NULL) {
            break;
        }
        if (fwrite(chunk, 1, (size_t)length, recording) != (size_t)length ||
            fflush(recording) != 0) {
            fclose(recording);
            return EXIT_FAILURE;
        }
    }
    fputs("\033[?1003l\033[?1002l\033[?1000l\033[?1006l\033[?1049l", stdout);
    fflush(stdout);
    return fclose(recording) == 0 && length >= 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

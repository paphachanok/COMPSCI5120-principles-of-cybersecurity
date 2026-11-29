#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define TARGET 0x514f5041524b4d55ULL

typedef struct {
    char note[24];
    uint64_t checkpoint;
} frame_t;

static void show_flag(void) {
    char flag[128] = {0};
    FILE *file = fopen("/app/flag.txt", "r");
    if (file && fgets(flag, sizeof flag, file)) printf("%s", flag);
}

static void run(void) {
    volatile frame_t frame;
    memset((void *)&frame, 0, sizeof frame);
    read(STDIN_FILENO, (void *)&frame, 64);  // Intentional lab vulnerability.
    if (frame.checkpoint == TARGET) show_flag();
    else puts("Checkpoint rejected.");
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--info") == 0) {
        printf("{\"challenge\":\"stack-coordinates\",\"buffer_bytes\":24,\"target\":\"0x%llx\",\"architecture\":\"x86-64 little-endian\"}\n", (unsigned long long)TARGET);
        return 0;
    }
    run();
}

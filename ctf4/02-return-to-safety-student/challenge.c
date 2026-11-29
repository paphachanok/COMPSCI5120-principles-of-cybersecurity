#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void show_flag(void) {
    char flag[128] = {0};
    FILE *file = fopen("/app/flag.txt", "r");
    if (file && fgets(flag, sizeof flag, file)) printf("%s", flag);
    _exit(0);
}

__attribute__((noinline, force_align_arg_pointer))
void win(void) { show_flag(); }

/* Exactly 72 bytes separate this stack buffer from the saved RIP. */
__attribute__((naked, noinline))
void vulnerable(void) {
    __asm__(
        "sub $0x48, %rsp\n"
        "xor %edi, %edi\n"
        "mov %rsp, %rsi\n"
        "mov $0x200, %edx\n"
        "call read@PLT\n"
        "add $0x48, %rsp\n"
        "ret\n"
    );
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (argc == 2 && strcmp(argv[1], "--info") == 0) {
        printf("{\"challenge\":\"return-to-safety\",\"offset_to_return\":72,\"win\":\"0x%lx\",\"protections\":[\"NX enabled\",\"no PIE for this lab\",\"no stack canary for this lab\"]}\n", (unsigned long)win);
        return 0;
    }
    vulnerable();
    puts("Normal return.");
}

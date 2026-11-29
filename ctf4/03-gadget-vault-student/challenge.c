#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PART_A 0x1337133713371337ULL
#define PART_B 0x0102030405060708ULL
#define TOKEN  0x524f505f5641554cULL

static void show_flag(void) {
    char flag[128] = {0};
    FILE *file = fopen("/app/flag.txt", "r");
    if (file && fgets(flag, sizeof flag, file)) printf("%s", flag);
    _exit(0);
}

__attribute__((naked, noinline)) void pop_rdi_ret(void) { __asm__("pop %rdi; ret"); }
__attribute__((naked, noinline)) void pop_rsi_ret(void) { __asm__("pop %rsi; ret"); }
__attribute__((naked, noinline)) void add_rdi_rsi_ret(void) { __asm__("add %rsi, %rdi; ret"); }

__attribute__((noinline, force_align_arg_pointer))
void open_vault(unsigned long total, unsigned long token) {
    if (total == PART_A + PART_B && token == TOKEN) show_flag();
    puts("Vault remains locked.");
    _exit(1);
}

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
        printf("{\"challenge\":\"gadget-vault\",\"offset_to_return\":72,\"gadgets\":{\"pop_rdi_ret\":\"0x%lx\",\"pop_rsi_ret\":\"0x%lx\",\"add_rdi_rsi_ret\":\"0x%lx\"},\"open_vault\":\"0x%lx\",\"part_a\":\"0x%llx\",\"part_b\":\"0x%llx\",\"token\":\"0x%llx\",\"protections\":[\"NX enabled\",\"no PIE for this lab\",\"no stack canary for this lab\"]}\n", (unsigned long)pop_rdi_ret, (unsigned long)pop_rsi_ret, (unsigned long)add_rdi_rsi_ret, (unsigned long)open_vault, (unsigned long long)PART_A, (unsigned long long)PART_B, (unsigned long long)TOKEN);
        return 0;
    }
    vulnerable();
    puts("Normal return.");
}

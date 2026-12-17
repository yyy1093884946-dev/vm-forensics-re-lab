/*
 * cpuid_probe.c - authority probe for the ACE "is this a VM" question.
 *
 * Prints the leaves an anti-cheat reads before it reads any HWID string:
 *   0x00000000 basic max + vendor (EBX,EDX,ECX)
 *   0x00000001 ECX[31] hypervisor-present, EDX feature word
 *   0x40000000..0x40000002 hypervisor vendor + version (EBX,ECX,EDX)
 *   0x80000000 extended max + vendor (EBX,EDX,ECX)
 *
 * The hypervisor leaf is queried unconditionally: VMware answers 0x40000000
 * with "VMwareVMware" unless hypervisor.cpuid.v0 = "FALSE" is set in the
 * .vmx. Masking cpuid.1.ecx bit 31 does not stop a direct query.
 *
 * Build: cl /nologo /W4 /O2 cpuid_probe.c
 */
#include <stdio.h>
#include <string.h>
#include <intrin.h>

typedef struct { unsigned r[4]; } Leaf;

static Leaf get(unsigned leaf, unsigned sub) {
    Leaf l;
    __cpuidex((int*)l.r, leaf, sub);
    return l;
}

/* basic/extended leaves: vendor = EBX, EDX, ECX */
static void vendor_basic(const char* tag, Leaf l) {
    char s[13];
    memcpy(s + 0, &l.r[1], 4);
    memcpy(s + 4, &l.r[3], 4);
    memcpy(s + 8, &l.r[2], 4);
    s[12] = 0;
    printf("%s = [%s]  ebx=%08X ecx=%08X edx=%08X\n", tag, s,
           l.r[1], l.r[2], l.r[3]);
}

/* hypervisor leaf: vendor = EBX, ECX, EDX */
static void vendor_hv(const char* tag, Leaf l) {
    char s[13];
    memcpy(s + 0, &l.r[1], 4);
    memcpy(s + 4, &l.r[2], 4);
    memcpy(s + 8, &l.r[3], 4);
    s[12] = 0;
    printf("%s = [%s]  ebx=%08X ecx=%08X edx=%08X\n", tag, s,
           l.r[1], l.r[2], l.r[3]);
}

int main(void) {
    Leaf l;

    l = get(0, 0);
    printf("MAX_BASIC = 0x%08X\n", l.r[0]);
    vendor_basic("VENDOR", l);

    l = get(1, 0);
    printf("LEAF1_ECX = 0x%08X\n", l.r[2]);
    printf("LEAF1_EDX = 0x%08X\n", l.r[3]);
    printf("HYPERVISOR_BIT = %d\n", (int)((l.r[2] >> 31) & 1));

    l = get(0x40000000u, 0);
    printf("HV_MAX_LEAF = 0x%08X\n", l.r[0]);
    vendor_hv("HV_VENDOR", l);

    l = get(0x40000001u, 0);
    printf("HV_INTERFACE = 0x%08X\n", l.r[0]);

    l = get(0x40000002u, 0);
    printf("HV_VERSION = %u.%u.%u\n", l.r[0], l.r[1], l.r[2]);

    l = get(0x80000000u, 0);
    printf("MAX_EXT = 0x%08X\n", l.r[0]);
    vendor_basic("EXT_VENDOR", l);

    {
        char brand[49];
        for (int i = 0; i < 3; i++) {
            l = get(0x80000002u + (unsigned)i, 0);
            memcpy(brand + i * 16, l.r, 16);
        }
        brand[48] = 0;
        printf("BRAND = [%s]\n", brand);
    }
    return 0;
}

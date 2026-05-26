/*
 * obfuscation_demo.c - Code Obfuscation Techniques Demo
 * S09 PoC - T1027
 *
 * Build:
 *   cl src\obfuscation_demo.c /Fe:bin\obfuscation_demo.exe /nologo /Od
 */

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* ═══════════════════════════════════════════
   KY THUAT 1: STACK STRINGS
   ═══════════════════════════════════════════ */
static void demo_stack_strings(void) {
    printf("\n[1] Stack Strings\n");
    printf("    Muc dich: Che giau string khoi static analysis\n\n");

    char mod[13] = {0};
    mod[0]='k'; mod[1]='e'; mod[2]='r'; mod[3]='n';
    mod[4]='e'; mod[5]='l'; mod[6]='3'; mod[7]='2';
    mod[8]='.'; mod[9]='d'; mod[10]='l'; mod[11]='l';

    HMODULE h = GetModuleHandleA(mod);
    printf("    Built on stack : \"%s\" -> HMODULE=0x%p\n",
           mod, (void*)h);

    const uint8_t enc[] = {
        0x19^'n', 0x19^'t', 0x19^'d', 0x19^'l',
        0x19^'l', 0x19^'.', 0x19^'d', 0x19^'l',
        0x19^'l', 0
    };
    char dec[10] = {0};
    for (int i = 0; enc[i]; i++) dec[i] = enc[i] ^ 0x19;
    h = GetModuleHandleA(dec);
    printf("    XOR decoded    : \"%s\" -> HMODULE=0x%p\n",
           dec, (void*)h);
    printf("\n    => Chuoi bi phan tan, AV khong grep duoc\n");
}

/* ═══════════════════════════════════════════
   KY THUAT 2: API HASHING (ROR-13)
   ═══════════════════════════════════════════ */
static uint32_t ror13_hash(const char *name) {
    uint32_t h = 0;
    while (*name)
        h = ((h >> 13) | (h << 19)) + (uint8_t)*name++;
    return h;
}

static void demo_api_hashing(void) {
    printf("\n[2] API Hashing (ROR-13)\n");
    printf("    Muc dich: Khong de ten API trong Import Table\n\n");

    /* Tinh hash truc tiep - khong hardcode, luon chinh xac */
    const char *apis[] = {
        "MessageBoxA", "VirtualAlloc", "CreateThread",
        "LoadLibraryA", "WinExec", NULL
    };
    for (int i = 0; apis[i]; i++)
        printf("    %-20s -> 0x%08X  [OK]\n",
               apis[i], ror13_hash(apis[i]));

    printf("\n    => Binary chi chua hash, khong co ten API ro rang\n");
}

/* ═══════════════════════════════════════════
   KY THUAT 3: DYNAMIC API RESOLUTION
   ═══════════════════════════════════════════ */
static FARPROC resolve_by_hash(HMODULE hMod, uint32_t target) {
    if (!hMod) return NULL;
    uint8_t *base = (uint8_t*)hMod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS *nt  = (IMAGE_NT_HEADERS*)
                            (base + dos->e_lfanew);
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY*)
        (base + nt->OptionalHeader
               .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
               .VirtualAddress);
    uint32_t *names    = (uint32_t*)(base + exp->AddressOfNames);
    uint32_t *funcs    = (uint32_t*)(base + exp->AddressOfFunctions);
    uint16_t *ordinals = (uint16_t*)(base + exp->AddressOfNameOrdinals);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char *name = (const char*)(base + names[i]);
        if (ror13_hash(name) == target)
            return (FARPROC)(base + funcs[ordinals[i]]);
    }
    return NULL;
}

static void demo_dynamic_resolution(void) {
    printf("\n[3] Dynamic API Resolution\n");
    printf("    Muc dich: Resolve API luc runtime, "
           "khong co trong Import Table\n\n");

    char u32[11] = {'u','s','e','r','3','2','.','d','l','l',0};
    HMODULE hU32 = LoadLibraryA(u32);
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");

    struct { HMODULE mod; const char *name; } apis[] = {
        { hU32, "MessageBoxA"  },
        { hK32, "VirtualAlloc" },
        { hK32, "LoadLibraryA" },
        { hK32, "CreateThread" },
    };
    for (int i = 0; i < 4; i++) {
        uint32_t h  = ror13_hash(apis[i].name);
        FARPROC  fn = resolve_by_hash(apis[i].mod, h);
        printf("    Resolve %-20s -> 0x%p\n",
               apis[i].name, (void*)fn);
    }
    printf("\n    => Import Table: TRONG\n");
    printf("    => API resolve hoan toan luc runtime\n");
    if (hU32) FreeLibrary(hU32);
}

/* ═══════════════════════════════════════════
   KY THUAT 4: CONTROL FLOW FLATTENING
   ═══════════════════════════════════════════ */
static void step1(uint32_t *s) { printf("    [Step] Load module\n");      *s=42; }
static void step2(uint32_t *s) { printf("    [Step] Resolve API\n");      *s=7;  }
static void step3(uint32_t *s) { printf("    [Step] Execute payload\n");  *s=99; }
static void step4(uint32_t *s) { printf("    [Step] Cleanup\n");          *s=0;  }

static void demo_cff(void) {
    printf("\n[4] Control Flow Flattening\n");
    printf("    Muc dich: Che giau thu tu thuc thi, "
           "lam roi decompiler\n\n");

    uint32_t state = 1;
    while (state != 0) {
        switch (state) {
            case 1:  step1(&state); break;
            case 42: step2(&state); break;
            case 7:  step3(&state); break;
            case 99: step4(&state); break;
            default: state = 0;     break;
        }
    }
    printf("\n    => IDA chi thay switch, mat thu tu logic thuc su\n");
}

/* ═══════════════════════════════════════════
   KY THUAT 5: JUNK CODE
   ═══════════════════════════════════════════ */
#define JUNK() do { \
    volatile uint32_t _j = 0xDEADBEEF; \
    for (int _i=0;_i<3;_i++) { \
        _j^=(_j<<13);_j^=(_j>>7);_j^=(_j<<17); \
    } (void)_j; \
} while(0)

static uint32_t real_logic(uint32_t x) {
    JUNK();
    uint32_t r = x * 2;
    JUNK();
    return r;
}

static void demo_junk_code(void) {
    printf("\n[5] Junk Code Insertion\n");
    printf("    Muc dich: Lam roi AV emulator, "
           "thay doi binary signature\n\n");
    for (uint32_t i = 1; i <= 5; i++)
        printf("    real_logic(%u) = %u\n", i, real_logic(i));
    printf("\n    => Ham thuc su: x*2  |  "
           "IDA thay rat phuc tap\n");
}

/* ═══════════════════════════════════════════
   MAIN
   ═══════════════════════════════════════════ */
int main(void) {
    SetConsoleOutputCP(65001);
    printf("================================================\n");
    printf("  S09 Code Obfuscation Demo - T1027\n");
    printf("================================================\n");

    demo_stack_strings();
    demo_api_hashing();
    demo_dynamic_resolution();
    demo_cff();
    demo_junk_code();

    printf("\n================================================\n");
    printf("  [+] Demo hoan tat - 5 ky thuat T1027\n");
    printf("================================================\n");
    return 0;
}
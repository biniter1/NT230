/*
 * detector.c - Packing Detection Tool
 * S09 - T1027
 *
 * 6 modules:
 *   1. PE Parser
 *   2. Signature Scanner    (UPX, MPRESS, MYPK, ...)
 *   3. Bintropy Engine      (per-block entropy)
 *   4. Byte Histogram       (chi-square, spike detection)
 *   5. PE Consistency Check (checksum, EP, sections)
 *   6. Import Fingerprint   (API combination detection)
 *
 * Build:
 *   cl src\detector.c /Fe:bin\detector.exe /nologo /Od /link kernel32.lib
 *
 * Dung:
 *   bin\detector.exe <file.exe>
 *   bin\detector.exe --scan <folder>
 */

#pragma comment(lib, "kernel32.lib")

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* ════════════════════════════════════════════
   CONSTANTS
   ════════════════════════════════════════════ */
#define MAX_FINDINGS     128
#define BLOCK_SIZE       256
#define SCORE_PACKED     70
#define SCORE_SUSPICIOUS 30

#define SEV_INFO  0
#define SEV_LOW   1
#define SEV_MED   2
#define SEV_HIGH  3

/* ANSI colors */
#define C_RED    "\x1b[91m"
#define C_YEL    "\x1b[93m"
#define C_GRN    "\x1b[92m"
#define C_CYN    "\x1b[96m"
#define C_WHT    "\x1b[97m"
#define C_GRY    "\x1b[90m"
#define C_RST    "\x1b[0m"

/* ════════════════════════════════════════════
   DATA STRUCTURES
   ════════════════════════════════════════════ */
typedef struct {
    int  sev;
    int  score;
    char module[24];
    char detail[256];
} Finding;

typedef struct {
    uint8_t  *buf;
    size_t    size;

    IMAGE_DOS_HEADER     *dos;
    IMAGE_NT_HEADERS     *nt;
    IMAGE_SECTION_HEADER *sections;
    WORD                  num_sections;

    Finding findings[MAX_FINDINGS];
    int     num_findings;
    int     total_score;

    /* Metrics */
    double  file_entropy;
    double  avg_block_entropy;
    double  max_block_entropy;
    double  high_block_ratio;
    int     transition_count;
    double  chi_square;
    int     spike_count;
    double  null_ratio;
    int     import_count;
    char    packer_name[32];
} ScanCtx;

/* ════════════════════════════════════════════
   HELPERS
   ════════════════════════════════════════════ */
static void add_finding(ScanCtx *ctx, int sev, int score,
                        const char *mod, const char *detail) {
    if (ctx->num_findings >= MAX_FINDINGS) return;
    Finding *f = &ctx->findings[ctx->num_findings++];
    f->sev   = sev;
    f->score = score;
    strncpy(f->module, mod,    sizeof(f->module)-1);
    strncpy(f->detail, detail, sizeof(f->detail)-1);
    ctx->total_score += score;
}

static double log2_approx(double p) {
    if (p <= 0.0) return 0.0;
    double x = p; int e = 0;
    while (x < 0.5)  { x *= 2.0; e--; }
    while (x >= 1.0) { x /= 2.0; e++; }
    double t = x - 0.7213;
    return (double)e + (-0.5573 + t*(2.2035 + t*(-1.8711)));
}

static double calc_entropy(const uint8_t *d, size_t n) {
    if (!n) return 0.0;
    size_t freq[256] = {0};
    for (size_t i = 0; i < n; i++) freq[d[i]]++;
    double e = 0.0;
    for (int i = 0; i < 256; i++) {
        if (!freq[i]) continue;
        double p = (double)freq[i] / (double)n;
        e -= p * log2_approx(p);
    }
    return e;
}

/* ════════════════════════════════════════════
   MODULE 1 – PE PARSER
   ════════════════════════════════════════════ */
static int parse_pe(ScanCtx *ctx) {
    if (ctx->size < sizeof(IMAGE_DOS_HEADER)) return 0;
    ctx->dos = (IMAGE_DOS_HEADER*)ctx->buf;
    if (ctx->dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;

    LONG off = ctx->dos->e_lfanew;
    if (off < 0 || (size_t)off + sizeof(IMAGE_NT_HEADERS)
        > ctx->size) return 0;

    ctx->nt = (IMAGE_NT_HEADERS*)(ctx->buf + off);
    if (ctx->nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    ctx->sections     = IMAGE_FIRST_SECTION(ctx->nt);
    ctx->num_sections = ctx->nt->FileHeader.NumberOfSections;
    if (ctx->num_sections > 96)
        ctx->num_sections = 96;
    return 1;
}

/* ════════════════════════════════════════════
   MODULE 2 – SIGNATURE SCANNER
   ════════════════════════════════════════════ */
static const struct {
    const char    *name;
    const uint8_t  sig[10];
    size_t         len;
    int            score;
} g_sigs[] = {
    { "UPX",      {'U','P','X','!'},              4, 50 },
    { "UPX",      {'U','P','X','0'},              4, 45 },
    { "UPX",      {'U','P','X','1'},              4, 45 },
    { "MPRESS",   {'M','P','R','E','S','S','1'},  7, 50 },
    { "MPRESS",   {'M','P','R','E','S','S','2'},  7, 50 },
    { "ASPack",   {0x60,0xE8,0,0,0,0,0x5D,0x81}, 8, 50 },
    { "MYPK",     {0x4D,0x59,0x50,0x4B},          4, 55 },
    { "PECompact",{'P','E','C','2'},              4, 45 },
    { "Themida",  {'T','h','e','m','i','d','a'},  7, 55 },
    { "VMProtect",{'V','M','P','r','o','t'},      6, 55 },
};
#define NUM_SIGS (sizeof(g_sigs)/sizeof(g_sigs[0]))

/*
 * Kiem tra offset co nam trong .rdata/.data khong
 * Neu co → la string literal trong code, khong phai packer sig
 */
static int offset_in_data_section(ScanCtx *ctx, size_t offset) {
    if (!ctx->nt) return 0;
    for (WORD i = 0; i < ctx->num_sections; i++) {
        char name[9] = {0};
        memcpy(name, ctx->sections[i].Name, 8);
        /* Bo qua .rdata va .data – chua string literals */
        if (_stricmp(name, ".rdata") != 0 &&
            _stricmp(name, ".data")  != 0) continue;
        size_t s = ctx->sections[i].PointerToRawData;
        size_t e = s + ctx->sections[i].SizeOfRawData;
        if (offset >= s && offset < e) return 1;
    }
    return 0;
}

static void scan_region(ScanCtx *ctx,
                        size_t start, size_t end,
                        const char *region) {
    if (end > ctx->size) end = ctx->size;
    for (size_t si = 0; si < NUM_SIGS; si++) {
        size_t slen = g_sigs[si].len;
        for (size_t i = start; i + slen <= end; i++) {
            if (memcmp(ctx->buf+i, g_sigs[si].sig, slen)==0) {
                /* Bo qua neu nam trong data section (string literal) */
                if (offset_in_data_section(ctx, i)) continue;
                char det[256];
                sprintf_s(det, sizeof(det),
                    "%s signature in %-8s @ offset 0x%zX",
                    g_sigs[si].name, region, i);
                add_finding(ctx, SEV_HIGH,
                            g_sigs[si].score,
                            "Signature", det);
                strncpy(ctx->packer_name,
                        g_sigs[si].name,
                        sizeof(ctx->packer_name)-1);
                break;
            }
        }
    }
}

static void run_signature(ScanCtx *ctx) {
    /* Scan toan bo file */
    scan_region(ctx, 0, ctx->size, "file");

    /* Scan overlay */
    if (ctx->nt) {
        uint32_t last_end = 0;
        for (WORD i = 0; i < ctx->num_sections; i++) {
            uint32_t e = ctx->sections[i].PointerToRawData
                       + ctx->sections[i].SizeOfRawData;
            if (e > last_end) last_end = e;
        }
        if (last_end < ctx->size)
            scan_region(ctx, last_end, ctx->size, "overlay");
    }

    /* Scan section names */
    if (!ctx->nt) return;
    const char *bad[] = {
        "UPX0","UPX1","UPX2","MPRESS1","MPRESS2",
        ".themida",".vmp0",".vmp1",".packed", NULL
    };
    for (WORD i = 0; i < ctx->num_sections; i++) {
        char name[9] = {0};
        memcpy(name, ctx->sections[i].Name, 8);
        for (int j = 0; bad[j]; j++) {
            if (_stricmp(name, bad[j]) == 0) {
                char det[128];
                sprintf_s(det, sizeof(det),
                    "Section '%s' = known packer name", name);
                add_finding(ctx, SEV_HIGH, 45,
                            "Signature", det);
            }
        }
    }
}

/* ════════════════════════════════════════════
   MODULE 3 – BINTROPY ENGINE
   ════════════════════════════════════════════ */
static void run_bintropy(ScanCtx *ctx) {
    size_t nb = (ctx->size + BLOCK_SIZE - 1) / BLOCK_SIZE;
    if (!nb) return;

    double *ents = (double*)HeapAlloc(
        GetProcessHeap(), 0, nb * sizeof(double));
    if (!ents) return;

    int    hi  = 0;
    double sum = 0.0, mx = 0.0;

    for (size_t i = 0; i < nb; i++) {
        size_t off = i * BLOCK_SIZE;
        size_t len = BLOCK_SIZE;
        if (off + len > ctx->size) len = ctx->size - off;
        double e = calc_entropy(ctx->buf + off, len);
        ents[i] = e;
        sum += e;
        if (e > mx) mx = e;
        if (e > 7.0) hi++;
    }

    ctx->avg_block_entropy = sum / (double)nb;
    ctx->max_block_entropy = mx;
    ctx->high_block_ratio  = (double)hi / (double)nb;
    ctx->file_entropy      = calc_entropy(ctx->buf, ctx->size);

    /* Transitions */
    int trans = 0;
    for (size_t i = 1; i < nb; i++) {
        double d = ents[i] - ents[i-1];
        if (d < 0) d = -d;
        if (d > 2.0) trans++;
    }
    ctx->transition_count = trans;
    HeapFree(GetProcessHeap(), 0, ents);

    char det[256];

    if (ctx->high_block_ratio > 0.7) {
        sprintf_s(det, sizeof(det),
            "%.0f%% blocks entropy>7.0  avg=%.3f max=%.3f",
            ctx->high_block_ratio*100,
            ctx->avg_block_entropy,
            ctx->max_block_entropy);
        add_finding(ctx, SEV_HIGH, 35, "Bintropy", det);
    } else if (ctx->high_block_ratio > 0.3) {
        sprintf_s(det, sizeof(det),
            "%.0f%% blocks entropy>7.0  avg=%.3f "
            "(partial encryption)",
            ctx->high_block_ratio*100,
            ctx->avg_block_entropy);
        add_finding(ctx, SEV_MED, 20, "Bintropy", det);
    }

    /* Low entropy + many transitions = padded packer */
    if (ctx->high_block_ratio < 0.3 &&
        trans > 15 &&
        ctx->avg_block_entropy > 5.5) {
        sprintf_s(det, sizeof(det),
            "Low avg entropy (%.3f) but %d transitions"
            " -> padded to evade detection",
            ctx->avg_block_entropy, trans);
        add_finding(ctx, SEV_HIGH, 30, "Bintropy", det);
    } else if (trans > 8) {
        sprintf_s(det, sizeof(det),
            "%d entropy transitions > 2.0"
            " -> mixed packed/clean regions", trans);
        add_finding(ctx, SEV_MED, 15, "Bintropy", det);
    }
}

/* ════════════════════════════════════════════
   MODULE 4 – BYTE HISTOGRAM ANALYZER
   ════════════════════════════════════════════ */
static void run_histogram(ScanCtx *ctx) {
    size_t freq[256] = {0};
    for (size_t i = 0; i < ctx->size; i++) freq[ctx->buf[i]]++;

    double n   = (double)ctx->size;
    double exp = n / 256.0;

    /* Chi-square: do lenh so voi uniform distribution */
    double chi = 0.0;
    for (int i = 0; i < 256; i++) {
        double d = (double)freq[i] - exp;
        chi += (d * d) / exp;
    }
    ctx->chi_square = chi;

    /* Spike detection: byte co tan suat > 5x trung binh */
    int spikes = 0;
    for (int i = 0; i < 256; i++)
        if ((double)freq[i] > exp * 5.0) spikes++;
    ctx->spike_count = spikes;

    ctx->null_ratio = (double)freq[0] / n;

    size_t print = 0;
    for (int i = 0x20; i <= 0x7E; i++) print += freq[i];
    double print_ratio = (double)print / n;

    char det[256];

    /* Chi-square thap = phan bo deu = encrypted */
    if (chi < 300.0) {
        sprintf_s(det, sizeof(det),
            "Chi-square=%.1f (<300) -> near-uniform "
            "byte dist (encrypted/compressed)", chi);
        add_finding(ctx, SEV_HIGH, 25, "Histogram", det);
    } else if (chi < 1000.0) {
        sprintf_s(det, sizeof(det),
            "Chi-square=%.1f (<1000) -> slightly uniform",
            chi);
        add_finding(ctx, SEV_MED, 15, "Histogram", det);
    }

    /* Spike + chi-square thap = padding nhan tao */
    if (spikes >= 2 && chi < 2000.0) {
        sprintf_s(det, sizeof(det),
            "%d byte-value spikes + low chi-square=%.1f"
            " -> artificial padding to reduce entropy",
            spikes, chi);
        add_finding(ctx, SEV_HIGH, 30, "Histogram", det);
    }

    /* Null ratio cao: chi flag neu file lon hon 50KB
       File nho co nhieu null padding la binh thuong */
    if (ctx->null_ratio > 0.3 && ctx->size > 51200) {
        sprintf_s(det, sizeof(det),
            "Null byte ratio=%.1f%% (>30%%)"
            " -> zero-padding detected",
            ctx->null_ratio * 100.0);
        add_finding(ctx, SEV_MED, 15, "Histogram", det);
    }

    if (print_ratio < 0.05 && ctx->size > 4096) {
        sprintf_s(det, sizeof(det),
            "Printable ratio=%.1f%% (<5%%)"
            " -> very few readable strings",
            print_ratio * 100.0);
        add_finding(ctx, SEV_MED, 20, "Histogram", det);
    }
}

/* ════════════════════════════════════════════
   MODULE 5 – PE CONSISTENCY CHECKER
   ════════════════════════════════════════════ */
static void run_pe_consistency(ScanCtx *ctx) {
    if (!ctx->nt) return;
    char det[256];

    /* [1] EntryPoint location */
    uint32_t ep = ctx->nt->OptionalHeader.AddressOfEntryPoint;
    WORD     ns = ctx->num_sections;

    if (ep && ns > 0) {
        IMAGE_SECTION_HEADER *last = &ctx->sections[ns-1];
        uint32_t ls = last->VirtualAddress;
        uint32_t le = ls + last->Misc.VirtualSize;

        if (ep >= ls && ep < le) {
            char sname[9] = {0};
            memcpy(sname, last->Name, 8);
            sprintf_s(det, sizeof(det),
                "EP RVA=0x%08X in LAST section '%s'"
                " -> packer stub pattern", ep, sname);
            add_finding(ctx, SEV_MED, 25,
                        "PE-Consistency", det);
        }

        int found = 0;
        for (WORD i = 0; i < ns; i++) {
            uint32_t s = ctx->sections[i].VirtualAddress;
            uint32_t e = s + ctx->sections[i].Misc.VirtualSize;
            if (ep >= s && ep < e) { found = 1; break; }
        }
        if (!found) {
            add_finding(ctx, SEV_HIGH, 30,
                        "PE-Consistency",
                        "EP not in any section -> severe anomaly");
        }
    }

    /* Overlay detection - chi flag neu overlay entropy cao */
    if (ctx->nt) {
        uint32_t last_end = 0;
        for (WORD i = 0; i < ctx->num_sections; i++) {
            uint32_t e = ctx->sections[i].PointerToRawData
                       + ctx->sections[i].SizeOfRawData;
            if (e > last_end) last_end = e;
        }
        if (last_end > 0 && last_end < (uint32_t)ctx->size) {
            size_t overlay_sz = ctx->size - last_end;
            double overlay_ent = calc_entropy(
                ctx->buf + last_end, overlay_sz);
            if (overlay_sz > 1024 && overlay_ent > 7.0) {
                char det[256];
                sprintf_s(det, sizeof(det),
                    "PE overlay %zu bytes, entropy=%.3f"
                    " -> possible encrypted payload",
                    overlay_sz, overlay_ent);
                add_finding(ctx, SEV_MED, 25,
                            "PE-Consistency", det);
            }
        }
    }

    /* [3] TimeDateStamp */
    uint32_t ts = ctx->nt->FileHeader.TimeDateStamp;
    if (ts == 0 || ts > 0x70000000u) {
        sprintf_s(det, sizeof(det),
            "TimeDateStamp=0x%08X %s -> suspicious",
            ts, ts==0 ? "(zero)" : "(out-of-range)");
        add_finding(ctx, SEV_LOW, 5,
                    "PE-Consistency", det);
    }

    /* [4] VirtualSize >> RawSize */
    for (WORD i = 0; i < ns; i++) {
        uint32_t vs = ctx->sections[i].Misc.VirtualSize;
        uint32_t rs = ctx->sections[i].SizeOfRawData;
        if (rs > 0 && vs > rs * 8) {
            char sname[9] = {0};
            memcpy(sname, ctx->sections[i].Name, 8);
            sprintf_s(det, sizeof(det),
                "Section '%s': VirtualSize(0x%X)"
                " >> RawSize(0x%X) (%.0fx)"
                " -> runtime unpacking",
                sname, vs, rs, (double)vs/rs);
            add_finding(ctx, SEV_HIGH, 25,
                        "PE-Consistency", det);
        }
    }

    /* [5] W+X section */
    for (WORD i = 0; i < ns; i++) {
        DWORD ch = ctx->sections[i].Characteristics;
        if ((ch & IMAGE_SCN_MEM_WRITE) &&
            (ch & IMAGE_SCN_MEM_EXECUTE)) {
            char sname[9] = {0};
            memcpy(sname, ctx->sections[i].Name, 8);
            sprintf_s(det, sizeof(det),
                "Section '%s' is WRITE+EXECUTE"
                " -> self-modifying / shellcode", sname);
            add_finding(ctx, SEV_HIGH, 30,
                        "PE-Consistency", det);
        }
    }
}

/* ════════════════════════════════════════════
   MODULE 6 – IMPORT FINGERPRINTER
   ════════════════════════════════════════════ */
static uint32_t ror13(const char *s) {
    uint32_t h = 0;
    while (*s) h = ((h>>13)|(h<<19)) + (uint8_t)*s++;
    return h;
}

static void run_imports(ScanCtx *ctx) {
    if (!ctx->nt) return;

    IMAGE_DATA_DIRECTORY *idd =
        &ctx->nt->OptionalHeader
         .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (!idd->VirtualAddress) {
        add_finding(ctx, SEV_HIGH, 40, "Imports",
            "No Import Directory -> custom loader / packed");
        return;
    }

    /* RVA → file offset */
    uint32_t imp_rva = idd->VirtualAddress;
    uint32_t imp_off = 0;
    for (WORD i = 0; i < ctx->num_sections; i++) {
        uint32_t s = ctx->sections[i].VirtualAddress;
        uint32_t e = s + ctx->sections[i].Misc.VirtualSize;
        if (imp_rva >= s && imp_rva < e) {
            imp_off = imp_rva - s
                    + ctx->sections[i].PointerToRawData;
            break;
        }
    }
    if (!imp_off || imp_off >= ctx->size) return;

    IMAGE_IMPORT_DESCRIPTOR *imp =
        (IMAGE_IMPORT_DESCRIPTOR*)(ctx->buf + imp_off);

    int      total  = 0;
    int      ndlls  = 0;
    uint32_t hashes[512];
    int      nhash  = 0;

    while (imp->Name && imp_off < ctx->size) {
        uint32_t thunk_rva = imp->OriginalFirstThunk
                           ? imp->OriginalFirstThunk
                           : imp->FirstThunk;
        uint32_t thunk_off = 0;
        for (WORD i = 0; i < ctx->num_sections; i++) {
            uint32_t s = ctx->sections[i].VirtualAddress;
            uint32_t e = s + ctx->sections[i].Misc.VirtualSize;
            if (thunk_rva >= s && thunk_rva < e) {
                thunk_off = thunk_rva - s
                          + ctx->sections[i].PointerToRawData;
                break;
            }
        }

        if (thunk_off && thunk_off < ctx->size) {
#ifdef _WIN64
            uint64_t *thunk = (uint64_t*)(ctx->buf+thunk_off);
            while (*thunk && thunk_off < ctx->size-8) {
                if (!(*thunk & 0x8000000000000000ULL)) {
                    uint32_t hr = (uint32_t)*thunk;
#else
            uint32_t *thunk = (uint32_t*)(ctx->buf+thunk_off);
            while (*thunk && thunk_off < ctx->size-4) {
                if (!(*thunk & 0x80000000)) {
                    uint32_t hr = *thunk;
#endif
                    uint32_t ho = 0;
                    for (WORD k=0;k<ctx->num_sections;k++){
                        uint32_t s=ctx->sections[k].VirtualAddress;
                        uint32_t e=s+ctx->sections[k].Misc.VirtualSize;
                        if(hr>=s&&hr<e){
                            ho=hr-s+ctx->sections[k].PointerToRawData;
                            break;
                        }
                    }
                    if (ho+2 < ctx->size) {
                        const char *fn =
                            (const char*)(ctx->buf+ho+2);
                        if (nhash < 512)
                            hashes[nhash++] = ror13(fn);
                        total++;
                    }
                }
                thunk++;
                thunk_off += sizeof(*thunk);
            }
        }
        ndlls++;
        imp++;
        imp_off += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }

    ctx->import_count = total;
    char det[256];

    if (total == 0) {
        add_finding(ctx, SEV_HIGH, 40, "Imports",
            "Import table empty -> all APIs resolved runtime");
    } else if (total < 5) {
        sprintf_s(det, sizeof(det),
            "Only %d imports (%d DLLs) -> stub loader",
            total, ndlls);
        add_finding(ctx, SEV_HIGH, 30, "Imports", det);
    } else if (total < 15) {
        sprintf_s(det, sizeof(det),
            "Low import count: %d -> suspicious", total);
        add_finding(ctx, SEV_MED, 15, "Imports", det);
    }

    /* Process Hollowing combo */
    uint32_t H_VA  = ror13("VirtualAllocEx");
    uint32_t H_WPM = ror13("WriteProcessMemory");
    uint32_t H_CP  = ror13("CreateProcessA");
    int has_va=0, has_wpm=0, has_cp=0;
    for (int i=0;i<nhash;i++){
        if(hashes[i]==H_VA)  has_va=1;
        if(hashes[i]==H_WPM) has_wpm=1;
        if(hashes[i]==H_CP)  has_cp=1;
    }
    if (has_va && has_wpm) {
        add_finding(ctx, SEV_HIGH, 40, "Imports",
            "VirtualAllocEx + WriteProcessMemory"
            " -> process injection pattern");
    }
    if (has_cp && has_wpm) {
        add_finding(ctx, SEV_HIGH, 45, "Imports",
            "CreateProcess + WriteProcessMemory"
            " -> process hollowing pattern");
    }
}

/* ════════════════════════════════════════════
   REPORT
   ════════════════════════════════════════════ */
static void enable_ansi(void) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  m = 0;
    GetConsoleMode(h, &m);
    SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

static const char *sev_str(int s) {
    switch(s){
        case SEV_HIGH: return "HIGH  ";
        case SEV_MED:  return "MEDIUM";
        case SEV_LOW:  return "LOW   ";
        default:       return "INFO  ";
    }
}
static const char *sev_col(int s) {
    switch(s){
        case SEV_HIGH: return C_RED;
        case SEV_MED:  return C_YEL;
        case SEV_LOW:  return C_CYN;
        default:       return C_GRY;
    }
}

static void print_report(ScanCtx *ctx, const char *path) {
    int score = ctx->total_score;
    const char *verdict, *vcol;
    if (score >= SCORE_PACKED) {
        verdict = "*** PACKED / MALICIOUS ***";
        vcol    = C_RED;
    } else if (score >= SCORE_SUSPICIOUS) {
        verdict = "!   SUSPICIOUS            ";
        vcol    = C_YEL;
    } else {
        verdict = "    CLEAN                 ";
        vcol    = C_GRN;
    }

    printf("\n" C_WHT
        "╔══════════════════════════════════════════════════╗\n"
        "║  S09 Packing Detector v1.0  -  T1027            ║\n"
        "╠══════════════════════════════════════════════════╣\n"
        C_RST);
    printf("  File     : %s\n", path);
    printf("  Size     : %zu bytes\n", ctx->size);
    if (ctx->nt)
        printf("  Machine  : %s  |  Sections: %d\n",
               ctx->nt->FileHeader.Machine==0x8664?"x64":"x86",
               ctx->num_sections);
    printf("  Entropy  : %.4f bits/byte\n", ctx->file_entropy);
    printf("  Score    : %d  "
           "(packed>=%d, suspicious>=%d)\n",
           score, SCORE_PACKED, SCORE_SUSPICIOUS);

    printf(C_WHT
        "╠══════════════════════════════════════════════════╣\n"
        C_RST);

    for (int i = 0; i < ctx->num_findings; i++) {
        Finding *f = &ctx->findings[i];
        printf("  %s[%s]%s %-15s %s\n",
               sev_col(f->sev), sev_str(f->sev), C_RST,
               f->module, f->detail);
    }
    if (!ctx->num_findings)
        printf("  " C_GRN "[INFO  ]" C_RST
               " No suspicious indicators\n");

    printf(C_WHT
        "╠══════════════════════════════════════════════════╣\n"
        C_RST);
    printf("  %sVERDICT : %s%s\n\n", vcol, verdict, C_RST);
}

/* ════════════════════════════════════════════
   SCAN ONE FILE
   ════════════════════════════════════════════ */
static void scan_file(const char *path) {
    HANDLE hf = CreateFileA(path, GENERIC_READ,
                            FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        printf("[-] Cannot open: %s\n", path); return;
    }
    DWORD fsz = GetFileSize(hf, NULL);
    if (!fsz || fsz == INVALID_FILE_SIZE) {
        CloseHandle(hf); return;
    }
    uint8_t *buf = (uint8_t*)HeapAlloc(
        GetProcessHeap(), 0, fsz);
    DWORD rd = 0;
    ReadFile(hf, buf, fsz, &rd, NULL);
    CloseHandle(hf);

    if (fsz < 2 || buf[0]!='M' || buf[1]!='Z') {
        printf("[-] Not PE: %s\n", path);
        HeapFree(GetProcessHeap(), 0, buf);
        return;
    }

    ScanCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.buf  = buf;
    ctx.size = (size_t)fsz;

    parse_pe(&ctx);
    run_signature(&ctx);
    run_bintropy(&ctx);
    run_histogram(&ctx);
    if (ctx.nt) {
        run_pe_consistency(&ctx);
        run_imports(&ctx);
    }

    print_report(&ctx, path);
    HeapFree(GetProcessHeap(), 0, buf);
}

/* ════════════════════════════════════════════
   SCAN FOLDER
   ════════════════════════════════════════════ */
static void scan_folder(const char *folder) {
    char pattern[MAX_PATH];
    sprintf_s(pattern, sizeof(pattern),
              "%s\\*.exe", folder);

    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        printf("[-] No .exe in: %s\n", folder);
        return;
    }
    int n = 0;
    do {
        char full[MAX_PATH];
        sprintf_s(full, sizeof(full),
                  "%s\\%s", folder, fd.cFileName);
        scan_file(full);
        n++;
    } while (FindNextFileA(hf, &fd));
    FindClose(hf);
    printf("[*] Scanned %d files.\n", n);
}

/* ════════════════════════════════════════════
   MAIN
   ════════════════════════════════════════════ */
int main(int argc, char *argv[]) {
    enable_ansi();
    SetConsoleOutputCP(65001);

    if (argc < 2) {
        printf("S09 Packing Detector v1.0  -  T1027\n\n");
        printf("Usage:\n");
        printf("  detector.exe <file.exe>\n");
        printf("  detector.exe --scan <folder>\n\n");
        printf("Examples:\n");
        printf("  detector.exe bin\\packed_notepad.exe\n");
        printf("  detector.exe --scan bin\\\n");
        return 1;
    }

    if (argc >= 3 && strcmp(argv[1],"--scan")==0)
        scan_folder(argv[2]);
    else
        scan_file(argv[1]);

    return 0;
}
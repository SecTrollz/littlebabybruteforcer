/* littlebabybruteforcer.c — a recovery utility for files you arent sure why you dont have the password to but are authorized to have the password for. made for backups/files that use OpenSSL "openssl enc -salt" derived
 * router backups (Arris/Sercomm/Netgear/D-Link/TP-Link/Motorola and others).
 *
 * Compile:
 *   clang -O3 -march=native -pthread -Wno-deprecated-declarations \
 *         -o baby_brute littlebabybruteforcer.c -lcrypto
 *
 * littlebabybruteforcer scope: every "Salted__" backup regardless of which -md / AES size
 * the vendor picked.  Supported plans:
 *
 *   openssl-aes256cbc-md5      default Arris / Sercomm / older Netgear
 *   openssl-aes256cbc-sha1     occasional legacy defaults
 *   openssl-aes256cbc-sha256   openssl ≥ 1.1.0 default; newer routers
 *   openssl-aes128cbc-md5      some Linksys / D-Link
 *   openssl-aes128cbc-sha256   some Linksys / D-Link (newer)
 *   openssl-aes192cbc-md5      rare
 *
 * Plans are added to g_plans[] in init_plans().  Everything else (detection,
 * worker dispatch, progress, CLI) is plan-agnostic.
 *
 * Modes:
 *   ./baby_brute <file>                        auto-strict (default)
 *   ./baby_brute --info <file>                 detection report
 *   ./baby_brute --list-plans                  plan registry
 *   ./baby_brute --plan-id <id> <file> [urls]  pin one plan
 *   ./baby_brute --plans all <file> [urls]     try every matching plan
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdarg.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <pthread.h>
#include <stdatomic.h>
#include <time.h>
#include <sys/sysinfo.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/stat.h>

#if defined(__x86_64__) || defined(__i386__)
#  define HAVE_X86 1
#  include <immintrin.h>
#  include <emmintrin.h>
#  include <wmmintrin.h>
#endif

#if defined(__aarch64__) || defined(__ARM_NEON)
#  define HAVE_ARM_NEON 1
#  include <arm_neon.h>
#  include <openssl/aes.h>
#endif

#define SALT_LEN     8
#define KEY_LEN      32
#define IV_LEN       16
#define MAX_THREADS  128
#define MAX_PLANS    16

#define CLR_RESET  "\033[0m"
#define CLR_BOLD   "\033[1m"
#define CLR_GREEN  "\033[32m"
#define CLR_CYAN   "\033[36m"
#define CLR_YELLOW "\033[33m"
#define CLR_DIM    "\033[2m"
#define CLR_RED    "\033[31m"

/* ============================================================
 *  Forward types
 * ============================================================ */
typedef struct crypto_plan crypto_plan_t;

typedef int (*pad_check_fn)(const unsigned char *prev_ct,
                            const unsigned char *last_ct,
                            const unsigned char *key);

typedef int (*validate_fn)(const unsigned char *pt, size_t len);

struct crypto_plan {
    const char *id;
    const char *description;
    const char *container_magic;
    size_t      container_header_len;
    size_t      salt_len;
    size_t      block_size;           /* EVP_CIPHER_block_size(cipher) */
    int         cipher_bits;          /* 128, 192, 256 */
    const EVP_CIPHER *cipher;
    const EVP_MD     *md;
    int         has_avx2_md5_kdf;     /* true only for MD5 + 48-byte-derived plans */
    int         pbkdf2_iters;         /* 0 = EVP_BytesToKey, >0 = PBKDF2-HMAC */
    pad_check_fn fast_pad_check;      /* NULL → OpenSSL fallback */
    validate_fn  validate;
};

/* ============================================================
 *  Hardware
 * ============================================================ */
typedef struct {
    int ncpu;
    char model[128];
    double freq_ghz;
    int aes_ni, vaes, avx, avx2, avx512, sha_ni;
    /* ARM64 fields — populated only on aarch64/NEON builds */
    int arm_aes_crypto;
    int arm_sha2_crypto;
    int arm_neon;
    long l1_kb, l2_kb, l3_kb;
    long mem_mb;
    int threads;
    int reserved;
    int batch;
    int aesni_usable;
    int avx2_usable;
    int arm_aes_usable;
    int neon_usable;
} hw_info_t;

static hw_info_t g_hw;

/* ============================================================
 *  Shared state
 * ============================================================ */
static atomic_int    g_found       = 0;
static atomic_int    g_done        = 0;
static atomic_ulong  g_tested      = 0;
static atomic_ulong  g_fp_count    = 0;
static atomic_size_t g_next_idx    = 0;
static atomic_int    g_wl_index    = 0;
static atomic_int    g_plan_index  = 0;
static size_t        g_total_words = 0;
static int           g_wl_count    = 0;
static int           g_plan_count  = 0;
static char          g_found_pw[512] = {0};
static unsigned char *g_ct         = NULL;
static size_t        g_ctlen       = 0;
static unsigned char *g_salt       = NULL;
static size_t        g_salt_len    = 0;
static pthread_mutex_t g_mutex     = PTHREAD_MUTEX_INITIALIZER;

/* ============================================================
 *  Plan registry
 * ============================================================ */
static crypto_plan_t g_plans[MAX_PLANS];

static int validate_generic(const unsigned char *pt, size_t len);

#ifdef HAVE_X86
static int fast_pad_aes256(const unsigned char *prev_ct,
                            const unsigned char *last_ct,
                            const unsigned char *key);
static int fast_pad_aes128(const unsigned char *prev_ct,
                            const unsigned char *last_ct,
                            const unsigned char *key);
#endif

#if defined(HAVE_ARM_NEON)
static int arm_fast_pad_aes256(const unsigned char *prev_ct,
                                const unsigned char *last_ct,
                                const unsigned char *key);
static int arm_fast_pad_aes128(const unsigned char *prev_ct,
                                const unsigned char *last_ct,
                                const unsigned char *key);
#endif

static void add_plan(int *n, const char *id, const char *desc,
                     const char *magic, size_t hlen, size_t slen,
                     int cbits, const EVP_CIPHER *cipher, const EVP_MD *md,
                     int simd)
{
    crypto_plan_t *p = &g_plans[*n];
    memset(p, 0, sizeof(*p));
    p->id = id;
    p->description = desc;
    p->container_magic = magic;
    p->container_header_len = hlen;
    p->salt_len = slen;
    p->block_size = (size_t)EVP_CIPHER_block_size(cipher);
    p->cipher_bits = cbits;
    p->cipher = cipher;
    p->md = md;
    p->has_avx2_md5_kdf = simd;
    p->pbkdf2_iters = 0;
    p->validate = validate_generic;

#ifdef HAVE_X86
    if (g_hw.aesni_usable) {
        /* AES-NI fast paths are AES-128/256 specific — gate on BOTH
         * cipher_bits AND block size (BF-CBC also has cipher_bits=128
         * but 8-byte blocks; must not get an AES-128 fast path). */
        size_t bs = EVP_CIPHER_block_size(cipher);
        if (cbits == 256 && bs == 16)
            p->fast_pad_check = fast_pad_aes256;
        else if (cbits == 128 && bs == 16)
            p->fast_pad_check = fast_pad_aes128;
    }
#endif
#if defined(HAVE_ARM_NEON)
    if (g_hw.arm_aes_usable) {
        size_t bs = EVP_CIPHER_block_size(cipher);
        if (cbits == 256 && bs == 16)
            p->fast_pad_check = arm_fast_pad_aes256;
        else if (cbits == 128 && bs == 16)
            p->fast_pad_check = arm_fast_pad_aes128;
    }
#endif
    (*n)++;
}

/* PBKDF2 variant — same shape as add_plan but sets pbkdf2_iters and
 * disables the AVX2 MD5 KDF (PBKDF2 is inherently scalar). */
static void add_pbkdf2_plan(int *n, const char *id, const char *desc,
                             const char *magic, size_t hlen, size_t slen,
                             int cbits, const EVP_CIPHER *cipher, const EVP_MD *md,
                             int iters)
{
    crypto_plan_t *p = &g_plans[*n];
    memset(p, 0, sizeof(*p));
    p->id = id;
    p->description = desc;
    p->container_magic = magic;
    p->container_header_len = hlen;
    p->salt_len = slen;
    p->block_size = (size_t)EVP_CIPHER_block_size(cipher);
    p->cipher_bits = cbits;
    p->cipher = cipher;
    p->md = md;
    p->has_avx2_md5_kdf = 0;
    p->pbkdf2_iters = iters;
    p->validate = validate_generic;

#ifdef HAVE_X86
    if (g_hw.aesni_usable) {
        size_t bs = EVP_CIPHER_block_size(cipher);
        if (cbits == 256 && bs == 16)
            p->fast_pad_check = fast_pad_aes256;
        else if (cbits == 128 && bs == 16)
            p->fast_pad_check = fast_pad_aes128;
    }
#endif
#if defined(HAVE_ARM_NEON)
    if (g_hw.arm_aes_usable) {
        size_t bs = EVP_CIPHER_block_size(cipher);
        if (cbits == 256 && bs == 16)
            p->fast_pad_check = arm_fast_pad_aes256;
        else if (cbits == 128 && bs == 16)
            p->fast_pad_check = arm_fast_pad_aes128;
    }
#endif
    (*n)++;
}

/* ============================================================
 *  Adding a new vendor format (Asus .CFG, Netgear, MikroTik, ...):
 *
 *    1. A plan entry already exists for every Salted__-family cipher
 *       and KDF; adding a new one is a one-liner in init_plans() below.
 *    2. For a truly different container (custom magic), copy add_plan()
 *       into a new helper that fills the fields you need, then call it
 *       here.  The worker, detection, and progress paths are all
 *       plan-agnostic — no other code needs to change.
 *    3. For a different KDF (HKDF, SHA-512, vendor-specific), either:
 *         - register a pbkdf2-style plan (PBKDF2 with your iteration
 *           count), or
 *         - add a `kdf_fn` pointer to crypto_plan_t and dispatch in
 *           try_password_with_plan().  That's the only function that
 *           actually performs key derivation.
 *    4. For per-vendor plaintext validation, pass a custom `validate`
 *       function instead of validate_generic().  See looks_random()
 *       and the magic checks in validate_generic() for the pattern.
 *
 *  The AES-NI and AVX2 fast paths are attached automatically based on
 *  cipher/key size — nothing vendor-specific needed there.
 * ============================================================ */
static void init_plans(int iterations_override) {
    int n = 0;
    const char *S = "Salted__";

    /* MD5 + AES-256-CBC — the Arris / Sercomm / older Netgear default.
     * Only this one gets the AVX2 multi-buffer MD5 accelerator. */
    add_plan(&n, "openssl-aes256cbc-md5",
             "openssl enc -aes-256-cbc -salt  (MD5 KDF)",
             S, 8, 8, 256, EVP_aes_256_cbc(), EVP_md5(), 1);

    add_plan(&n, "openssl-aes256cbc-sha1",
             "openssl enc -aes-256-cbc -salt -md sha1",
             S, 8, 8, 256, EVP_aes_256_cbc(), EVP_sha1(), 0);

    add_plan(&n, "openssl-aes256cbc-sha256",
             "openssl enc -aes-256-cbc -salt -md sha256  (openssl >= 1.1.0 default)",
             S, 8, 8, 256, EVP_aes_256_cbc(), EVP_sha256(), 0);

    add_plan(&n, "openssl-aes128cbc-md5",
             "openssl enc -aes-128-cbc -salt  (MD5 KDF)",
             S, 8, 8, 128, EVP_aes_128_cbc(), EVP_md5(), 0);

    add_plan(&n, "openssl-aes128cbc-sha256",
             "openssl enc -aes-128-cbc -salt -md sha256",
             S, 8, 8, 128, EVP_aes_128_cbc(), EVP_sha256(), 0);

    add_plan(&n, "openssl-aes192cbc-md5",
             "openssl enc -aes-192-cbc -salt  (MD5 KDF)",
             S, 8, 8, 192, EVP_aes_192_cbc(), EVP_md5(), 0);

    /* Non-AES block ciphers — same Salted__ container, older firmware.
     * Note: cipher_bits=128 for BF-CBC is the key size (Blowfish 128-bit),
     * not the block size (8 bytes).  add_plan sets block_size from
     * EVP_CIPHER_block_size, so alignment checks work correctly. */
    add_plan(&n, "openssl-3descbc-md5",
             "openssl enc -des-ede3-cbc -salt  (MD5 KDF)",
             S, 8, 8, 192, EVP_des_ede3_cbc(), EVP_md5(), 0);
    add_plan(&n, "openssl-bfcbc-md5",
             "openssl enc -bf-cbc -salt  (MD5 KDF)",
             S, 8, 8, 128, EVP_bf_cbc(), EVP_md5(), 0);

    /* PBKDF2-HMAC variants.  Some firmware emit a Salted__ header but use
     * PBKDF2 instead of EVP_BytesToKey — the container cannot distinguish
     * them, so both are tried.  If --iterations N was passed, register only
     * that count; otherwise sweep the common values. */
    if (iterations_override > 0) {
        char idbuf[64], descbuf[96];
        snprintf(idbuf, sizeof(idbuf), "openssl-aes256cbc-pbkdf2-sha256-%d",
                 iterations_override);
        snprintf(descbuf, sizeof(descbuf),
                 "PBKDF2-HMAC-SHA256, %d iters, AES-256-CBC", iterations_override);
        add_pbkdf2_plan(&n, strdup(idbuf), strdup(descbuf),
                        S, 8, 8, 256, EVP_aes_256_cbc(), EVP_sha256(),
                        iterations_override);
    } else {
        add_pbkdf2_plan(&n, "openssl-aes256cbc-pbkdf2-sha256-1000",
                        "PBKDF2-HMAC-SHA256, 1000 iters, AES-256-CBC",
                        S, 8, 8, 256, EVP_aes_256_cbc(), EVP_sha256(), 1000);
        add_pbkdf2_plan(&n, "openssl-aes256cbc-pbkdf2-sha256-10000",
                        "PBKDF2-HMAC-SHA256, 10000 iters, AES-256-CBC",
                        S, 8, 8, 256, EVP_aes_256_cbc(), EVP_sha256(), 10000);
        add_pbkdf2_plan(&n, "openssl-aes256cbc-pbkdf2-sha256-100000",
                        "PBKDF2-HMAC-SHA256, 100000 iters, AES-256-CBC",
                        S, 8, 8, 256, EVP_aes_256_cbc(), EVP_sha256(), 100000);
        add_pbkdf2_plan(&n, "openssl-aes128cbc-pbkdf2-sha256-1000",
                        "PBKDF2-HMAC-SHA256, 1000 iters, AES-128-CBC",
                        S, 8, 8, 128, EVP_aes_128_cbc(), EVP_sha256(), 1000);
    }

    /* Sentinel */
    memset(&g_plans[n], 0, sizeof(crypto_plan_t));
    g_plan_count = n;
}

/* ============================================================
 *  Hardware detection
 * ============================================================ */
static int cpu_has_flag(const char *line, const char *flag) {
    char needle[64], hay[1024];
    snprintf(needle, sizeof(needle), " %s ", flag);
    snprintf(hay, sizeof(hay), " %s ", line);
    return strstr(hay, needle) != NULL;
}

static void detect_hardware(void) {
    memset(&g_hw, 0, sizeof(g_hw));
    g_hw.ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (g_hw.ncpu < 1) g_hw.ncpu = 1;

    FILE *f = fopen("/proc/cpuinfo", "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            if (!g_hw.model[0] && strncmp(line, "model name", 10) == 0) {
                char *p = strchr(line, ':');
                if (p) {
                    p++; while (*p == ' ' || *p == '\t') p++;
                    strncpy(g_hw.model, p, sizeof(g_hw.model) - 1);
                    char *nl = strchr(g_hw.model, '\n');
                    if (nl) *nl = 0;
                }
            } else if (!g_hw.model[0] && strncmp(line, "Hardware", 8) == 0) {
                /* ARM64 /proc/cpuinfo uses "Hardware" instead of "model name" */
                char *p = strchr(line, ':');
                if (p) {
                    p++; while (*p == ' ' || *p == '\t') p++;
                    strncpy(g_hw.model, p, sizeof(g_hw.model) - 1);
                    char *nl = strchr(g_hw.model, '\n');
                    if (nl) *nl = 0;
                }
            } else if (g_hw.freq_ghz == 0 && strncmp(line, "cpu MHz", 7) == 0) {
                char *p = strchr(line, ':');
                if (p) g_hw.freq_ghz = atof(p + 1) / 1000.0;
            } else if (strncmp(line, "flags", 5) == 0) {
                /* x86 cpuinfo */
                char *p = strchr(line, ':');
                if (p) {
                    if (cpu_has_flag(p, "aes"))     g_hw.aes_ni = 1;
                    if (cpu_has_flag(p, "vaes"))    g_hw.vaes   = 1;
                    if (cpu_has_flag(p, "avx"))     g_hw.avx    = 1;
                    if (cpu_has_flag(p, "avx2"))    g_hw.avx2   = 1;
                    if (cpu_has_flag(p, "avx512f")) g_hw.avx512 = 1;
                    if (cpu_has_flag(p, "sha_ni"))  g_hw.sha_ni = 1;
                }
            } else if (strncmp(line, "Features", 8) == 0) {
                /* aarch64 cpuinfo.  "aes" = ARM crypto extensions AES
                 * (not x86 AES-NI — same flag name, different semantics). */
                char *p = strchr(line, ':');
                if (p) {
                    if (cpu_has_flag(p, "aes"))     g_hw.arm_aes_crypto = 1;
                    if (cpu_has_flag(p, "sha1"))    g_hw.arm_sha2_crypto = 1;
                    if (cpu_has_flag(p, "sha2"))    g_hw.arm_sha2_crypto = 1;
                    if (cpu_has_flag(p, "asimd"))   g_hw.arm_neon = 1;
                }
            }
        }
        fclose(f);
    }

#if (defined(__GNUC__) || defined(__clang__)) && \
    (defined(__x86_64__) || defined(__i386__))
    __builtin_cpu_init();
    if (__builtin_cpu_supports("aes"))     g_hw.aes_ni = 1;
    if (__builtin_cpu_supports("avx2"))    g_hw.avx2   = 1;
    if (__builtin_cpu_supports("avx512f")) g_hw.avx512 = 1;
#endif

    for (int i = 0; i < 12; i++) {
        char path[256];
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu0/cache/index%d/level", i);
        FILE *lf = fopen(path, "r");
        if (!lf) break;
        long lvl = 0;
        if (fscanf(lf, "%ld", &lvl) != 1) { fclose(lf); break; }
        fclose(lf);

        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu0/cache/index%d/size", i);
        FILE *sf = fopen(path, "r");
        if (sf) {
            char sz[32];
            if (fgets(sz, sizeof(sz), sf)) {
                long v = atol(sz);
                if (strchr(sz, 'M')) v *= 1024;
                if (lvl == 1) g_hw.l1_kb = v;
                else if (lvl == 2) g_hw.l2_kb = v;
                else if (lvl == 3) g_hw.l3_kb = v;
            }
            fclose(sf);
        }
    }

    FILE *mf = fopen("/proc/meminfo", "r");
    if (mf) {
        char line[256];
        while (fgets(line, sizeof(line), mf)) {
            if (strncmp(line, "MemTotal:", 9) == 0) {
                long kb = 0;
                if (sscanf(line, "MemTotal: %ld kB", &kb) == 1)
                    g_hw.mem_mb = kb / 1024;
                break;
            }
        }
        fclose(mf);
    }

    int reserved;
#if defined(__aarch64__) || defined(__ARM_NEON)
    /* ARM / mobile: more aggressive reservation to avoid thermal throttle.
     * An 8-core big.LITTLE phone gets 5 workers (was 7). Fewer busy cores
     * means less thermal buildup and often HIGHER sustained throughput than
     * over-threading, which hits throttle within 1-2 minutes. */
    if      (g_hw.ncpu >= 32) reserved = 8;
    else if (g_hw.ncpu >= 16) reserved = 4;
    else if (g_hw.ncpu >= 8)  reserved = 3;
    else if (g_hw.ncpu >= 4)  reserved = 1;
    else                      reserved = 0;
#else
    if      (g_hw.ncpu >= 64) reserved = 8;
    else if (g_hw.ncpu >= 32) reserved = 4;
    else if (g_hw.ncpu >= 16) reserved = 2;
    else if (g_hw.ncpu >= 8)  reserved = 1;
    else                      reserved = 0;
#endif

    int threads = g_hw.ncpu - reserved;
    if (threads < 1) threads = 1;
    if (threads > MAX_THREADS) threads = MAX_THREADS;
    g_hw.threads = threads;
    g_hw.reserved = reserved;

    if      (g_hw.ncpu >= 32) g_hw.batch = 4;
    else if (g_hw.ncpu >= 16) g_hw.batch = 8;
    else                      g_hw.batch = 16;

#ifdef HAVE_X86
    g_hw.aesni_usable   = g_hw.aes_ni ? 1 : 0;
    g_hw.avx2_usable    = g_hw.avx2 ? 1 : 0;
    g_hw.arm_aes_usable = 0;
    g_hw.neon_usable    = 0;
#elif defined(HAVE_ARM_NEON)
    g_hw.aesni_usable   = 0;
    g_hw.avx2_usable    = 0;
    g_hw.arm_aes_usable = g_hw.arm_aes_crypto ? 1 : 0;
    g_hw.neon_usable    = g_hw.arm_neon ? 1 : 0;
#else
    g_hw.aesni_usable   = 0;
    g_hw.avx2_usable    = 0;
    g_hw.arm_aes_usable = 0;
    g_hw.neon_usable    = 0;
#endif
}

static void print_hardware(void) {
    char buf[256];
    printf("\n" CLR_BOLD "┌─ HARDWARE " CLR_RESET "─────────────────────────────────────────────────────────" CLR_BOLD "┐" CLR_RESET "\n");
    printf("│ CPU:      %-56s │\n", g_hw.model[0] ? g_hw.model : "(unknown)");
    if (g_hw.freq_ghz > 0)
        snprintf(buf, sizeof(buf), "%d logical @ %.2f GHz", g_hw.ncpu, g_hw.freq_ghz);
    else
        snprintf(buf, sizeof(buf), "%d logical cores", g_hw.ncpu);
    printf("│ Cores:    %-56s │\n", buf);

    char feats[128] = "";
    if (g_hw.aes_ni)         strcat(feats, "AES-NI ");
    if (g_hw.vaes)           strcat(feats, "VAES ");
    if (g_hw.avx)            strcat(feats, "AVX ");
    if (g_hw.avx2)           strcat(feats, "AVX2 ");
    if (g_hw.avx512)         strcat(feats, "AVX-512 ");
    if (g_hw.sha_ni)         strcat(feats, "SHA-NI ");
    if (g_hw.arm_aes_crypto) strcat(feats, "ARM-AES ");
    if (g_hw.arm_sha2_crypto)strcat(feats, "ARM-SHA2 ");
    if (g_hw.arm_neon)       strcat(feats, "NEON ");
    if (!feats[0])   strcpy(feats, "(baseline)");
    printf("│ Features: %-56s │\n", feats);

    snprintf(buf, sizeof(buf), "%d workers (%d reserved), batch=%d",
             g_hw.threads, g_hw.reserved, g_hw.batch);
    printf("│ Tuned:    %-56s │\n", buf);

    snprintf(buf, sizeof(buf), "AES-NI=%s  AVX2-MD5=%s  ARM-AES=%s  NEON=%s",
             g_hw.aesni_usable ? "on" : "off",
             g_hw.avx2_usable ? "on" : "off",
             g_hw.arm_aes_usable ? "on" : "off",
             g_hw.neon_usable ? "on" : "off");
    printf("│ Fastpath: %-56s │\n", buf);
    printf(CLR_BOLD "└─────────────────────────────────────────────────────────────────┘" CLR_RESET "\n");}

/* ============================================================
 *  AES-NI fast paths
 * ============================================================ */
#ifdef HAVE_X86

/* --- AES-256 key schedule + decrypt (verified FIPS-197) --- */
__attribute__((target("aes,sse2")))
static void aes256_expand_key(const unsigned char *userkey, __m128i rk[15]) {
    __m128i t1 = _mm_loadu_si128((const __m128i *)userkey);
    __m128i t3 = _mm_loadu_si128((const __m128i *)(userkey + 16));
    rk[0] = t1;
    rk[1] = t3;

#define KEXP_1(t1p, t2p) do { \
    __m128i _t4; \
    *(t2p) = _mm_shuffle_epi32(*(t2p), 0xff); \
    _t4 = _mm_slli_si128(*(t1p), 4); \
    *(t1p) = _mm_xor_si128(*(t1p), _t4); \
    _t4 = _mm_slli_si128(_t4, 4); \
    *(t1p) = _mm_xor_si128(*(t1p), _t4); \
    _t4 = _mm_slli_si128(_t4, 4); \
    *(t1p) = _mm_xor_si128(*(t1p), _t4); \
    *(t1p) = _mm_xor_si128(*(t1p), *(t2p)); \
} while (0)

#define KEXP_2(t1p, t3p) do { \
    __m128i _t2, _t4; \
    _t4 = _mm_aeskeygenassist_si128(*(t1p), 0x00); \
    _t2 = _mm_shuffle_epi32(_t4, 0xaa); \
    _t4 = _mm_slli_si128(*(t3p), 4); \
    *(t3p) = _mm_xor_si128(*(t3p), _t4); \
    _t4 = _mm_slli_si128(_t4, 4); \
    *(t3p) = _mm_xor_si128(*(t3p), _t4); \
    _t4 = _mm_slli_si128(_t4, 4); \
    *(t3p) = _mm_xor_si128(*(t3p), _t4); \
    *(t3p) = _mm_xor_si128(*(t3p), _t2); \
} while (0)

    __m128i t2;
    t2 = _mm_aeskeygenassist_si128(t3, 0x01); KEXP_1(&t1, &t2); rk[2] = t1;
                                              KEXP_2(&t1, &t3); rk[3] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x02); KEXP_1(&t1, &t2); rk[4] = t1;
                                              KEXP_2(&t1, &t3); rk[5] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x04); KEXP_1(&t1, &t2); rk[6] = t1;
                                              KEXP_2(&t1, &t3); rk[7] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x08); KEXP_1(&t1, &t2); rk[8] = t1;
                                              KEXP_2(&t1, &t3); rk[9] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x10); KEXP_1(&t1, &t2); rk[10] = t1;
                                              KEXP_2(&t1, &t3); rk[11] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x20); KEXP_1(&t1, &t2); rk[12] = t1;
                                              KEXP_2(&t1, &t3); rk[13] = t3;
    t2 = _mm_aeskeygenassist_si128(t3, 0x40); KEXP_1(&t1, &t2); rk[14] = t1;
#undef KEXP_1
#undef KEXP_2
}

__attribute__((target("aes,sse2")))
static inline __m128i aes256_decrypt_block(__m128i c, const __m128i rk[15]) {
    __m128i x = _mm_xor_si128(c, rk[14]);
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[13]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[12]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[11]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[10]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[9]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[8]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[7]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[6]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[5]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[4]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[3]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[2]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[1]));
    x = _mm_aesdeclast_si128(x, rk[0]);
    return x;
}

__attribute__((target("aes,sse2")))
static int aesni_check_last_block_256(const unsigned char *prev_ct,
                                       const unsigned char *last_ct,
                                       const unsigned char *key)
{
    __m128i rk[15];
    aes256_expand_key(key, rk);
    __m128i c  = _mm_loadu_si128((const __m128i *)last_ct);
    __m128i p  = aes256_decrypt_block(c, rk);
    __m128i iv = _mm_loadu_si128((const __m128i *)prev_ct);
    p = _mm_xor_si128(p, iv);
    unsigned char out[16];
    _mm_storeu_si128((__m128i *)out, p);
    unsigned char pad = out[15];
    if (pad < 1 || pad > 16) return 0;
    for (int i = 0; i < pad; i++)
        if (out[15 - i] != pad) return 0;
    return 1;
}

__attribute__((target("aes,sse2")))
static void aesni_cbc_decrypt_256(const unsigned char *ct, size_t ctlen,
                                   const unsigned char *key,
                                   const unsigned char *iv,
                                   unsigned char *out)
{
    __m128i rk[15];
    aes256_expand_key(key, rk);
    __m128i dk[15];
    dk[0] = rk[14];
    for (int i = 1; i < 14; i++)
        dk[i] = _mm_aesimc_si128(rk[14 - i]);
    dk[14] = rk[0];

    __m128i prev = _mm_loadu_si128((const __m128i *)iv);
    for (size_t off = 0; off < ctlen; off += 16) {
        __m128i c = _mm_loadu_si128((const __m128i *)(ct + off));
        __m128i x = _mm_xor_si128(c, dk[0]);
        for (int r = 1; r < 14; r++)
            x = _mm_aesdec_si128(x, dk[r]);
        x = _mm_aesdeclast_si128(x, dk[14]);
        x = _mm_xor_si128(x, prev);
        prev = c;
        _mm_storeu_si128((__m128i *)(out + off), x);
    }
}

/* --- AES-128 key schedule + decrypt --- */
__attribute__((target("aes,sse2")))
static void aes128_expand_key(const unsigned char *userkey, __m128i rk[11]) {
    __m128i t1 = _mm_loadu_si128((const __m128i *)userkey);
    rk[0] = t1;

#define AES128_STEP(rcon, idx) do { \
    __m128i _t2 = _mm_aeskeygenassist_si128(t1, rcon); \
    _t2 = _mm_shuffle_epi32(_t2, 0xff); \
    __m128i _t3 = _mm_slli_si128(t1, 4); \
    t1 = _mm_xor_si128(t1, _t3); \
    _t3 = _mm_slli_si128(_t3, 4); \
    t1 = _mm_xor_si128(t1, _t3); \
    _t3 = _mm_slli_si128(_t3, 4); \
    t1 = _mm_xor_si128(t1, _t3); \
    t1 = _mm_xor_si128(t1, _t2); \
    rk[idx] = t1; \
} while (0)

    AES128_STEP(0x01, 1);
    AES128_STEP(0x02, 2);
    AES128_STEP(0x04, 3);
    AES128_STEP(0x08, 4);
    AES128_STEP(0x10, 5);
    AES128_STEP(0x20, 6);
    AES128_STEP(0x40, 7);
    AES128_STEP(0x80, 8);
    AES128_STEP(0x1b, 9);
    AES128_STEP(0x36, 10);
#undef AES128_STEP
}

__attribute__((target("aes,sse2")))
static inline __m128i aes128_decrypt_block(__m128i c, const __m128i rk[11]) {
    __m128i x = _mm_xor_si128(c, rk[10]);
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[9]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[8]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[7]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[6]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[5]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[4]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[3]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[2]));
    x = _mm_aesdec_si128(x, _mm_aesimc_si128(rk[1]));
    x = _mm_aesdeclast_si128(x, rk[0]);
    return x;
}

__attribute__((target("aes,sse2")))
static int aesni_check_last_block_128(const unsigned char *prev_ct,
                                       const unsigned char *last_ct,
                                       const unsigned char *key)
{
    __m128i rk[11];
    aes128_expand_key(key, rk);
    __m128i c  = _mm_loadu_si128((const __m128i *)last_ct);
    __m128i p  = aes128_decrypt_block(c, rk);
    __m128i iv = _mm_loadu_si128((const __m128i *)prev_ct);
    p = _mm_xor_si128(p, iv);
    unsigned char out[16];
    _mm_storeu_si128((__m128i *)out, p);
    unsigned char pad = out[15];
    if (pad < 1 || pad > 16) return 0;
    for (int i = 0; i < pad; i++)
        if (out[15 - i] != pad) return 0;
    return 1;
}

__attribute__((target("aes,sse2")))
static void aesni_cbc_decrypt_128(const unsigned char *ct, size_t ctlen,
                                   const unsigned char *key,
                                   const unsigned char *iv,
                                   unsigned char *out)
{
    __m128i rk[11];
    aes128_expand_key(key, rk);
    __m128i dk[11];
    dk[0] = rk[10];
    for (int i = 1; i < 10; i++)
        dk[i] = _mm_aesimc_si128(rk[10 - i]);
    dk[10] = rk[0];

    __m128i prev = _mm_loadu_si128((const __m128i *)iv);
    for (size_t off = 0; off < ctlen; off += 16) {
        __m128i c = _mm_loadu_si128((const __m128i *)(ct + off));
        __m128i x = _mm_xor_si128(c, dk[0]);
        for (int r = 1; r < 10; r++)
            x = _mm_aesdec_si128(x, dk[r]);
        x = _mm_aesdeclast_si128(x, dk[10]);
        x = _mm_xor_si128(x, prev);
        prev = c;
        _mm_storeu_si128((__m128i *)(out + off), x);
    }
}

static int fast_pad_aes256(const unsigned char *p, const unsigned char *l,
                           const unsigned char *k)
{ return aesni_check_last_block_256(p, l, k); }

static int fast_pad_aes128(const unsigned char *p, const unsigned char *l,
                           const unsigned char *k)
{ return aesni_check_last_block_128(p, l, k); }

#endif /* HAVE_X86 */

/* ============================================================
 *  ARM Crypto Extensions — AES via OpenSSL low-level API
 *
 *  On ARM64 with crypto extensions, AES_set_decrypt_key compiles to the
 *  accelerated key schedule (aese/aesmc internally), and AES_decrypt uses
 *  the crypto extension instructions. This path eliminates the
 *  EVP_CIPHER_CTX allocation overhead that the generic EVP path pays per
 *  password. Expected ~1.3-1.5x speedup for AES-256/AES-128 plans.
 * ============================================================ */
#if defined(HAVE_ARM_NEON)

static int arm_aes_check_last_block_256(const unsigned char *prev_ct,
                                         const unsigned char *last_ct,
                                         const unsigned char *key)
{
    AES_KEY akey;
    AES_set_decrypt_key(key, 256, &akey);
    unsigned char p[16];
    AES_decrypt(last_ct, p, &akey);
    for (int i = 0; i < 16; i++) p[i] ^= prev_ct[i];
    unsigned char pad = p[15];
    if (pad < 1 || pad > 16) return 0;
    for (int i = 0; i < pad; i++)
        if (p[15 - i] != pad) return 0;
    return 1;
}

static int arm_aes_check_last_block_128(const unsigned char *prev_ct,
                                         const unsigned char *last_ct,
                                         const unsigned char *key)
{
    AES_KEY akey;
    AES_set_decrypt_key(key, 128, &akey);
    unsigned char p[16];
    AES_decrypt(last_ct, p, &akey);
    for (int i = 0; i < 16; i++) p[i] ^= prev_ct[i];
    unsigned char pad = p[15];
    if (pad < 1 || pad > 16) return 0;
    for (int i = 0; i < pad; i++)
        if (p[15 - i] != pad) return 0;
    return 1;
}

static void arm_cbc_decrypt_256(const unsigned char *ct, size_t ctlen,
                                 const unsigned char *key,
                                 const unsigned char *iv,
                                 unsigned char *out)
{
    AES_KEY akey;
    AES_set_decrypt_key(key, 256, &akey);
    unsigned char iv_copy[16];
    memcpy(iv_copy, iv, 16);
    AES_cbc_encrypt(ct, out, ctlen, &akey, iv_copy, AES_DECRYPT);
}

static void arm_cbc_decrypt_128(const unsigned char *ct, size_t ctlen,
                                 const unsigned char *key,
                                 const unsigned char *iv,
                                 unsigned char *out)
{
    AES_KEY akey;
    AES_set_decrypt_key(key, 128, &akey);
    unsigned char iv_copy[16];
    memcpy(iv_copy, iv, 16);
    AES_cbc_encrypt(ct, out, ctlen, &akey, iv_copy, AES_DECRYPT);
}

static int arm_fast_pad_aes256(const unsigned char *p, const unsigned char *l,
                                const unsigned char *k)
{ return arm_aes_check_last_block_256(p, l, k); }

static int arm_fast_pad_aes128(const unsigned char *p, const unsigned char *l,
                                const unsigned char *k)
{ return arm_aes_check_last_block_128(p, l, k); }

#endif /* HAVE_ARM_NEON */

/* ============================================================
 *  AVX2 multi-buffer MD5 (8 lanes) — verified correct padding
 * ============================================================ */
#ifdef HAVE_X86

#if defined(__GNUC__) || defined(__clang__)
#  define AVX2_TARGET __attribute__((target("avx2")))
#else
#  define AVX2_TARGET
#endif

static inline int md5_nblocks(uint32_t len) {
    if (len <= 55)  return 1;
    if (len <= 119) return 2;
    return 0;
}

static inline int md5_common_nblocks(const uint32_t len[8], int count) {
    int nb = md5_nblocks(len[0]);
    if (nb == 0) return 0;
    for (int l = 1; l < count; l++)
        if (md5_nblocks(len[l]) != nb) return 0;
    return nb;
}

#define MD5_F(b,c,d) _mm256_or_si256(_mm256_and_si256(b,c), _mm256_andnot_si256(b,d))
#define MD5_G(b,c,d) _mm256_or_si256(_mm256_and_si256(b,d), _mm256_andnot_si256(d,c))
#define MD5_H(b,c,d) _mm256_xor_si256(_mm256_xor_si256(b,c), d)
#define MD5_I(b,c,d) _mm256_xor_si256(c, _mm256_or_si256(b, _mm256_xor_si256(d, _mm256_set1_epi32(-1))))

#define ROTL32(x,n) _mm256_or_si256(_mm256_slli_epi32(x,n), _mm256_srli_epi32(x, 32-(n)))

#define MD5_STEP(fn, a, b, c, d, W, k, s, T) do { \
    a = _mm256_add_epi32(a, _mm256_add_epi32(fn(b,c,d), _mm256_add_epi32(W[k], _mm256_set1_epi32((int)(T))))); \
    a = _mm256_add_epi32(b, ROTL32(a, s)); \
} while (0)

AVX2_TARGET
static void md5_compress8(__m256i *a, __m256i *b, __m256i *c, __m256i *d,
                          const __m256i W[16])
{
    __m256i A = *a, B = *b, C = *c, D = *d;
    MD5_STEP(MD5_F, A,B,C,D, W,  0,  7, 0xd76aa478);
    MD5_STEP(MD5_F, D,A,B,C, W,  1, 12, 0xe8c7b756);
    MD5_STEP(MD5_F, C,D,A,B, W,  2, 17, 0x242070db);
    MD5_STEP(MD5_F, B,C,D,A, W,  3, 22, 0xc1bdceee);
    MD5_STEP(MD5_F, A,B,C,D, W,  4,  7, 0xf57c0faf);
    MD5_STEP(MD5_F, D,A,B,C, W,  5, 12, 0x4787c62a);
    MD5_STEP(MD5_F, C,D,A,B, W,  6, 17, 0xa8304613);
    MD5_STEP(MD5_F, B,C,D,A, W,  7, 22, 0xfd469501);
    MD5_STEP(MD5_F, A,B,C,D, W,  8,  7, 0x698098d8);
    MD5_STEP(MD5_F, D,A,B,C, W,  9, 12, 0x8b44f7af);
    MD5_STEP(MD5_F, C,D,A,B, W, 10, 17, 0xffff5bb1);
    MD5_STEP(MD5_F, B,C,D,A, W, 11, 22, 0x895cd7be);
    MD5_STEP(MD5_F, A,B,C,D, W, 12,  7, 0x6b901122);
    MD5_STEP(MD5_F, D,A,B,C, W, 13, 12, 0xfd987193);
    MD5_STEP(MD5_F, C,D,A,B, W, 14, 17, 0xa679438e);
    MD5_STEP(MD5_F, B,C,D,A, W, 15, 22, 0x49b40821);

    MD5_STEP(MD5_G, A,B,C,D, W,  1,  5, 0xf61e2562);
    MD5_STEP(MD5_G, D,A,B,C, W,  6,  9, 0xc040b340);
    MD5_STEP(MD5_G, C,D,A,B, W, 11, 14, 0x265e5a51);
    MD5_STEP(MD5_G, B,C,D,A, W,  0, 20, 0xe9b6c7aa);
    MD5_STEP(MD5_G, A,B,C,D, W,  5,  5, 0xd62f105d);
    MD5_STEP(MD5_G, D,A,B,C, W, 10,  9, 0x02441453);
    MD5_STEP(MD5_G, C,D,A,B, W, 15, 14, 0xd8a1e681);
    MD5_STEP(MD5_G, B,C,D,A, W,  4, 20, 0xe7d3fbc8);
    MD5_STEP(MD5_G, A,B,C,D, W,  9,  5, 0x21e1cde6);
    MD5_STEP(MD5_G, D,A,B,C, W, 14,  9, 0xc33707d6);
    MD5_STEP(MD5_G, C,D,A,B, W,  3, 14, 0xf4d50d87);
    MD5_STEP(MD5_G, B,C,D,A, W,  8, 20, 0x455a14ed);
    MD5_STEP(MD5_G, A,B,C,D, W, 13,  5, 0xa9e3e905);
    MD5_STEP(MD5_G, D,A,B,C, W,  2,  9, 0xfcefa3f8);
    MD5_STEP(MD5_G, C,D,A,B, W,  7, 14, 0x676f02d9);
    MD5_STEP(MD5_G, B,C,D,A, W, 12, 20, 0x8d2a4c8a);

    MD5_STEP(MD5_H, A,B,C,D, W,  5,  4, 0xfffa3942);
    MD5_STEP(MD5_H, D,A,B,C, W,  8, 11, 0x8771f681);
    MD5_STEP(MD5_H, C,D,A,B, W, 11, 16, 0x6d9d6122);
    MD5_STEP(MD5_H, B,C,D,A, W, 14, 23, 0xfde5380c);
    MD5_STEP(MD5_H, A,B,C,D, W,  1,  4, 0xa4beea44);
    MD5_STEP(MD5_H, D,A,B,C, W,  4, 11, 0x4bdecfa9);
    MD5_STEP(MD5_H, C,D,A,B, W,  7, 16, 0xf6bb4b60);
    MD5_STEP(MD5_H, B,C,D,A, W, 10, 23, 0xbebfbc70);
    MD5_STEP(MD5_H, A,B,C,D, W, 13,  4, 0x289b7ec6);
    MD5_STEP(MD5_H, D,A,B,C, W,  0, 11, 0xeaa127fa);
    MD5_STEP(MD5_H, C,D,A,B, W,  3, 16, 0xd4ef3085);
    MD5_STEP(MD5_H, B,C,D,A, W,  6, 23, 0x04881d05);
    MD5_STEP(MD5_H, A,B,C,D, W,  9,  4, 0xd9d4d039);
    MD5_STEP(MD5_H, D,A,B,C, W, 12, 11, 0xe6db99e5);
    MD5_STEP(MD5_H, C,D,A,B, W, 15, 16, 0x1fa27cf8);
    MD5_STEP(MD5_H, B,C,D,A, W,  2, 23, 0xc4ac5665);

    MD5_STEP(MD5_I, A,B,C,D, W,  0,  6, 0xf4292244);
    MD5_STEP(MD5_I, D,A,B,C, W,  7, 10, 0x432aff97);
    MD5_STEP(MD5_I, C,D,A,B, W, 14, 15, 0xab9423a7);
    MD5_STEP(MD5_I, B,C,D,A, W,  5, 21, 0xfc93a039);
    MD5_STEP(MD5_I, A,B,C,D, W, 12,  6, 0x655b59c3);
    MD5_STEP(MD5_I, D,A,B,C, W,  3, 10, 0x8f0ccc92);
    MD5_STEP(MD5_I, C,D,A,B, W, 10, 15, 0xffeff47d);
    MD5_STEP(MD5_I, B,C,D,A, W,  1, 21, 0x85845dd1);
    MD5_STEP(MD5_I, A,B,C,D, W,  8,  6, 0x6fa87e4f);
    MD5_STEP(MD5_I, D,A,B,C, W, 15, 10, 0xfe2ce6e0);
    MD5_STEP(MD5_I, C,D,A,B, W,  6, 15, 0xa3014314);
    MD5_STEP(MD5_I, B,C,D,A, W, 13, 21, 0x4e0811a1);
    MD5_STEP(MD5_I, A,B,C,D, W,  4,  6, 0xf7537e82);
    MD5_STEP(MD5_I, D,A,B,C, W, 11, 10, 0xbd3af235);
    MD5_STEP(MD5_I, C,D,A,B, W,  2, 15, 0x2ad7d2bb);
    MD5_STEP(MD5_I, B,C,D,A, W,  9, 21, 0xeb86d391);

    *a = _mm256_add_epi32(A, *a);
    *b = _mm256_add_epi32(B, *b);
    *c = _mm256_add_epi32(C, *c);
    *d = _mm256_add_epi32(D, *d);
}

AVX2_TARGET
static void build_block8(const uint8_t * const in[8], const uint32_t len[8],
                         int nblocks, int block_idx, __m256i W[16])
{
    uint8_t pad[8][128];
    memset(pad, 0, sizeof(pad));
    size_t trailer_off = (size_t)nblocks * 64 - 8;

    for (int l = 0; l < 8; l++) {
        memcpy(pad[l], in[l], len[l]);
        pad[l][len[l]] = 0x80;
        uint64_t bitlen = (uint64_t)len[l] * 8;
        memcpy(&pad[l][trailer_off], &bitlen, 8);
    }

    uint32_t m[8][16];
    for (int l = 0; l < 8; l++) {
        int off = block_idx * 64;
        for (int w = 0; w < 16; w++)
            memcpy(&m[l][w], &pad[l][off + w * 4], 4);
    }
    for (int w = 0; w < 16; w++)
        W[w] = _mm256_set_epi32(m[7][w], m[6][w], m[5][w], m[4][w],
                                 m[3][w], m[2][w], m[1][w], m[0][w]);
}

AVX2_TARGET
static void md5_x8(const uint8_t * const in[8], const uint32_t len[8],
                   int nblocks, uint8_t out[8][16])
{
    __m256i a = _mm256_set1_epi32(0x67452301);
    __m256i b = _mm256_set1_epi32((int)0xefcdab89);
    __m256i c = _mm256_set1_epi32((int)0x98badcfe);
    __m256i d = _mm256_set1_epi32(0x10325476);

    __m256i W[16];
    for (int blk = 0; blk < nblocks; blk++) {
        build_block8(in, len, nblocks, blk, W);
        md5_compress8(&a, &b, &c, &d, W);
    }

    uint32_t sa[8], sb[8], sc[8], sd[8];
    _mm256_storeu_si256((__m256i *)sa, a);
    _mm256_storeu_si256((__m256i *)sb, b);
    _mm256_storeu_si256((__m256i *)sc, c);
    _mm256_storeu_si256((__m256i *)sd, d);

    for (int l = 0; l < 8; l++) {
        memcpy(out[l] +  0, &sa[l], 4);
        memcpy(out[l] +  4, &sb[l], 4);
        memcpy(out[l] +  8, &sc[l], 4);
        memcpy(out[l] + 12, &sd[l], 4);
    }
}

AVX2_TARGET
static void md5_batch(const uint8_t *in[8], uint32_t len[8],
                      int count, uint8_t digests[8][16])
{
    int nb = md5_common_nblocks(len, count);
    if (nb == 0) {
        for (int l = 0; l < count; l++)
            MD5(in[l], len[l], digests[l]);
        return;
    }
    uint32_t dead_len = (nb == 1) ? 0 : 56;
    for (int l = count; l < 8; l++) len[l] = dead_len;
    md5_x8(in, len, nb, digests);
}

/* MD5-based EVP_BytesToKey ×8 for 48-byte (AES-256) derived keys. */
AVX2_TARGET
static void evp_bytes_to_key_x8_md5_256(char **pws, int count,
                                         const unsigned char *salt,
                                         unsigned char key[8][KEY_LEN],
                                         unsigned char iv[8][IV_LEN])
{
    uint8_t  digests[8][16];
    uint8_t  buf[8][640];
    const uint8_t *in[8];
    uint32_t len[8];

    for (int l = count; l < 8; l++) {
        memset(buf[l], 0, 56);
        in[l]  = buf[l];
        len[l] = 0;
    }

    /* Round 1 */
    for (int l = 0; l < count; l++) {
        size_t pl = strlen(pws[l]);
        memcpy(buf[l], pws[l], pl);
        memcpy(buf[l] + pl, salt, SALT_LEN);
        in[l]  = buf[l];
        len[l] = (uint32_t)(pl + SALT_LEN);
    }
    md5_batch(in, len, count, digests);
    for (int l = 0; l < count; l++) memcpy(key[l], digests[l], 16);

    /* Round 2 */
    for (int l = 0; l < count; l++) {
        size_t pl = strlen(pws[l]);
        memcpy(buf[l], digests[l], 16);
        memcpy(buf[l] + 16, pws[l], pl);
        memcpy(buf[l] + 16 + pl, salt, SALT_LEN);
        in[l]  = buf[l];
        len[l] = (uint32_t)(16 + pl + SALT_LEN);
    }
    md5_batch(in, len, count, digests);
    for (int l = 0; l < count; l++) memcpy(key[l] + 16, digests[l], 16);

    /* Round 3 — IV derivation.
     *
     * Skipped in the SIMD fast path: the AES-NI padding check only uses
     * the key (CBC last-block IV = previous CT block, derived inside the
     * check).  When padding hits, the rare FP path goes through
     * try_password_with_plan which re-derives key+IV via scalar OpenSSL.
     * `iv` output is therefore stale — callers must not read it. */
    (void)iv;
}

#endif /* HAVE_X86 */

/* ============================================================
 *  NEON 4-way multi-buffer MD5 (ARM64)
 *
 *  Same structure as AVX2 8-way, but 4 lanes per vector (128-bit NEON
 *  vs 256-bit AVX2). Half the parallelism of AVX2 but ~2x faster than
 *  scalar MD5 on ARM. MD5 is ~70-80% of per-password cost, so this is
 *  the single biggest ARM speedup available.
 *
 *  Block-count logic is inlined here (not md5_nblocks) because that
 *  helper lives inside #ifdef HAVE_X86 and isn't visible on ARM.
 * ============================================================ */
#if defined(HAVE_ARM_NEON)

#define MD5_F_N(b,c,d) vorrq_u32(vandq_u32(b,c), vandq_u32(vmvnq_u32(b), d))
#define MD5_G_N(b,c,d) vorrq_u32(vandq_u32(b,d), vandq_u32(vmvnq_u32(d), c))
#define MD5_H_N(b,c,d) veorq_u32(veorq_u32(b,c), d)
#define MD5_I_N(b,c,d) veorq_u32(c, vorrq_u32(b, veorq_u32(d, vdupq_n_u32(0xffffffffu))))

#define ROTL32_N(x,n) vorrq_u32(vshlq_n_u32(x,n), vshrq_n_u32(x, 32-(n)))

#define MD5_STEP_N(fn, a, b, c, d, W, k, s, T) do { \
    a = vaddq_u32(a, vaddq_u32(fn(b,c,d), vaddq_u32(W[k], vdupq_n_u32((uint32_t)(T))))); \
    a = vaddq_u32(b, ROTL32_N(a, s)); \
} while (0)

static inline int md5_common_nblocks4(const uint32_t len[4], int count) {
    int nb = (len[0] <= 55) ? 1 : (len[0] <= 119) ? 2 : 0;
    if (nb == 0) return 0;
    for (int l = 1; l < count; l++) {
        int nbl = (len[l] <= 55) ? 1 : (len[l] <= 119) ? 2 : 0;
        if (nbl != nb) return 0;
    }
    return nb;
}

static void md5_compress4(uint32x4_t *a, uint32x4_t *b, uint32x4_t *c, uint32x4_t *d,
                          const uint32x4_t W[16])
{
    uint32x4_t A = *a, B = *b, C = *c, D = *d;

    MD5_STEP_N(MD5_F_N, A,B,C,D, W,  0,  7, 0xd76aa478);
    MD5_STEP_N(MD5_F_N, D,A,B,C, W,  1, 12, 0xe8c7b756);
    MD5_STEP_N(MD5_F_N, C,D,A,B, W,  2, 17, 0x242070db);
    MD5_STEP_N(MD5_F_N, B,C,D,A, W,  3, 22, 0xc1bdceee);
    MD5_STEP_N(MD5_F_N, A,B,C,D, W,  4,  7, 0xf57c0faf);
    MD5_STEP_N(MD5_F_N, D,A,B,C, W,  5, 12, 0x4787c62a);
    MD5_STEP_N(MD5_F_N, C,D,A,B, W,  6, 17, 0xa8304613);
    MD5_STEP_N(MD5_F_N, B,C,D,A, W,  7, 22, 0xfd469501);
    MD5_STEP_N(MD5_F_N, A,B,C,D, W,  8,  7, 0x698098d8);
    MD5_STEP_N(MD5_F_N, D,A,B,C, W,  9, 12, 0x8b44f7af);
    MD5_STEP_N(MD5_F_N, C,D,A,B, W, 10, 17, 0xffff5bb1);
    MD5_STEP_N(MD5_F_N, B,C,D,A, W, 11, 22, 0x895cd7be);
    MD5_STEP_N(MD5_F_N, A,B,C,D, W, 12,  7, 0x6b901122);
    MD5_STEP_N(MD5_F_N, D,A,B,C, W, 13, 12, 0xfd987193);
    MD5_STEP_N(MD5_F_N, C,D,A,B, W, 14, 17, 0xa679438e);
    MD5_STEP_N(MD5_F_N, B,C,D,A, W, 15, 22, 0x49b40821);

    MD5_STEP_N(MD5_G_N, A,B,C,D, W,  1,  5, 0xf61e2562);
    MD5_STEP_N(MD5_G_N, D,A,B,C, W,  6,  9, 0xc040b340);
    MD5_STEP_N(MD5_G_N, C,D,A,B, W, 11, 14, 0x265e5a51);
    MD5_STEP_N(MD5_G_N, B,C,D,A, W,  0, 20, 0xe9b6c7aa);
    MD5_STEP_N(MD5_G_N, A,B,C,D, W,  5,  5, 0xd62f105d);
    MD5_STEP_N(MD5_G_N, D,A,B,C, W, 10,  9, 0x02441453);
    MD5_STEP_N(MD5_G_N, C,D,A,B, W, 15, 14, 0xd8a1e681);
    MD5_STEP_N(MD5_G_N, B,C,D,A, W,  4, 20, 0xe7d3fbc8);
    MD5_STEP_N(MD5_G_N, A,B,C,D, W,  9,  5, 0x21e1cde6);
    MD5_STEP_N(MD5_G_N, D,A,B,C, W, 14,  9, 0xc33707d6);
    MD5_STEP_N(MD5_G_N, C,D,A,B, W,  3, 14, 0xf4d50d87);
    MD5_STEP_N(MD5_G_N, B,C,D,A, W,  8, 20, 0x455a14ed);
    MD5_STEP_N(MD5_G_N, A,B,C,D, W, 13,  5, 0xa9e3e905);
    MD5_STEP_N(MD5_G_N, D,A,B,C, W,  2,  9, 0xfcefa3f8);
    MD5_STEP_N(MD5_G_N, C,D,A,B, W,  7, 14, 0x676f02d9);
    MD5_STEP_N(MD5_G_N, B,C,D,A, W, 12, 20, 0x8d2a4c8a);

    MD5_STEP_N(MD5_H_N, A,B,C,D, W,  5,  4, 0xfffa3942);
    MD5_STEP_N(MD5_H_N, D,A,B,C, W,  8, 11, 0x8771f681);
    MD5_STEP_N(MD5_H_N, C,D,A,B, W, 11, 16, 0x6d9d6122);
    MD5_STEP_N(MD5_H_N, B,C,D,A, W, 14, 23, 0xfde5380c);
    MD5_STEP_N(MD5_H_N, A,B,C,D, W,  1,  4, 0xa4beea44);
    MD5_STEP_N(MD5_H_N, D,A,B,C, W,  4, 11, 0x4bdecfa9);
    MD5_STEP_N(MD5_H_N, C,D,A,B, W,  7, 16, 0xf6bb4b60);
    MD5_STEP_N(MD5_H_N, B,C,D,A, W, 10, 23, 0xbebfbc70);
    MD5_STEP_N(MD5_H_N, A,B,C,D, W, 13,  4, 0x289b7ec6);
    MD5_STEP_N(MD5_H_N, D,A,B,C, W,  0, 11, 0xeaa127fa);
    MD5_STEP_N(MD5_H_N, C,D,A,B, W,  3, 16, 0xd4ef3085);
    MD5_STEP_N(MD5_H_N, B,C,D,A, W,  6, 23, 0x04881d05);
    MD5_STEP_N(MD5_H_N, A,B,C,D, W,  9,  4, 0xd9d4d039);
    MD5_STEP_N(MD5_H_N, D,A,B,C, W, 12, 11, 0xe6db99e5);
    MD5_STEP_N(MD5_H_N, C,D,A,B, W, 15, 16, 0x1fa27cf8);
    MD5_STEP_N(MD5_H_N, B,C,D,A, W,  2, 23, 0xc4ac5665);

    MD5_STEP_N(MD5_I_N, A,B,C,D, W,  0,  6, 0xf4292244);
    MD5_STEP_N(MD5_I_N, D,A,B,C, W,  7, 10, 0x432aff97);
    MD5_STEP_N(MD5_I_N, C,D,A,B, W, 14, 15, 0xab9423a7);
    MD5_STEP_N(MD5_I_N, B,C,D,A, W,  5, 21, 0xfc93a039);
    MD5_STEP_N(MD5_I_N, A,B,C,D, W, 12,  6, 0x655b59c3);
    MD5_STEP_N(MD5_I_N, D,A,B,C, W,  3, 10, 0x8f0ccc92);
    MD5_STEP_N(MD5_I_N, C,D,A,B, W, 10, 15, 0xffeff47d);
    MD5_STEP_N(MD5_I_N, B,C,D,A, W,  1, 21, 0x85845dd1);
    MD5_STEP_N(MD5_I_N, A,B,C,D, W,  8,  6, 0x6fa87e4f);
    MD5_STEP_N(MD5_I_N, D,A,B,C, W, 15, 10, 0xfe2ce6e0);
    MD5_STEP_N(MD5_I_N, C,D,A,B, W,  6, 15, 0xa3014314);
    MD5_STEP_N(MD5_I_N, B,C,D,A, W, 13, 21, 0x4e0811a1);
    MD5_STEP_N(MD5_I_N, A,B,C,D, W,  4,  6, 0xf7537e82);
    MD5_STEP_N(MD5_I_N, D,A,B,C, W, 11, 10, 0xbd3af235);
    MD5_STEP_N(MD5_I_N, C,D,A,B, W,  2, 15, 0x2ad7d2bb);
    MD5_STEP_N(MD5_I_N, B,C,D,A, W,  9, 21, 0xeb86d391);

    *a = vaddq_u32(A, *a);
    *b = vaddq_u32(B, *b);
    *c = vaddq_u32(C, *c);
    *d = vaddq_u32(D, *d);
}

static void build_block4(const uint8_t * const in[4], const uint32_t len[4],
                         int nblocks, int block_idx, uint32x4_t W[16])
{
    uint8_t pad[4][128];
    memset(pad, 0, sizeof(pad));
    size_t trailer_off = (size_t)nblocks * 64 - 8;

    for (int l = 0; l < 4; l++) {
        memcpy(pad[l], in[l], len[l]);
        pad[l][len[l]] = 0x80;
        uint64_t bitlen = (uint64_t)len[l] * 8;
        memcpy(&pad[l][trailer_off], &bitlen, 8);
    }

    uint32_t m[4][16];
    for (int l = 0; l < 4; l++) {
        int off = block_idx * 64;
        for (int w = 0; w < 16; w++)
            memcpy(&m[l][w], &pad[l][off + w * 4], 4);
    }
    for (int w = 0; w < 16; w++) {
        W[w] = vsetq_lane_u32(m[0][w], vdupq_n_u32(0), 0);
        W[w] = vsetq_lane_u32(m[1][w], W[w], 1);
        W[w] = vsetq_lane_u32(m[2][w], W[w], 2);
        W[w] = vsetq_lane_u32(m[3][w], W[w], 3);
    }
}

static void md5_x4(const uint8_t * const in[4], const uint32_t len[4],
                   int nblocks, uint8_t out[4][16])
{
    uint32x4_t a = vdupq_n_u32(0x67452301);
    uint32x4_t b = vdupq_n_u32(0xefcdab89);
    uint32x4_t c = vdupq_n_u32(0x98badcfe);
    uint32x4_t d = vdupq_n_u32(0x10325476);

    uint32x4_t W[16];
    for (int blk = 0; blk < nblocks; blk++) {
        build_block4(in, len, nblocks, blk, W);
        md5_compress4(&a, &b, &c, &d, W);
    }

    uint32_t sa[4], sb[4], sc[4], sd[4];
    vst1q_u32(sa, a);
    vst1q_u32(sb, b);
    vst1q_u32(sc, c);
    vst1q_u32(sd, d);

    for (int l = 0; l < 4; l++) {
        memcpy(out[l] +  0, &sa[l], 4);
        memcpy(out[l] +  4, &sb[l], 4);
        memcpy(out[l] +  8, &sc[l], 4);
        memcpy(out[l] + 12, &sd[l], 4);
    }
}

static void md5_batch4(const uint8_t *in[4], uint32_t len[4],
                       int count, uint8_t digests[4][16])
{
    int nb = md5_common_nblocks4(len, count);
    if (nb == 0) {
        for (int l = 0; l < count; l++)
            MD5(in[l], len[l], digests[l]);
        return;
    }
    uint32_t dead_len = (nb == 1) ? 0 : 56;
    for (int l = count; l < 4; l++) len[l] = dead_len;
    md5_x4(in, len, nb, digests);
}

/* MD5-based EVP_BytesToKey ×4 for 48-byte (AES-256) derived keys. */
static void evp_bytes_to_key_x4_md5_256(char **pws, int count,
                                         const unsigned char *salt,
                                         unsigned char key[4][KEY_LEN],
                                         unsigned char iv[4][IV_LEN])
{
    uint8_t  digests[4][16];
    uint8_t  buf[4][640];
    const uint8_t *in[4];
    uint32_t len[4];

    for (int l = count; l < 4; l++) {
        memset(buf[l], 0, 56);
        in[l]  = buf[l];
        len[l] = 0;
    }

    /* Round 1 */
    for (int l = 0; l < count; l++) {
        size_t pl = strlen(pws[l]);
        memcpy(buf[l], pws[l], pl);
        memcpy(buf[l] + pl, salt, SALT_LEN);
        in[l]  = buf[l];
        len[l] = (uint32_t)(pl + SALT_LEN);
    }
    md5_batch4(in, len, count, digests);
    for (int l = 0; l < count; l++) memcpy(key[l], digests[l], 16);

    /* Round 2 */
    for (int l = 0; l < count; l++) {
        size_t pl = strlen(pws[l]);
        memcpy(buf[l], digests[l], 16);
        memcpy(buf[l] + 16, pws[l], pl);
        memcpy(buf[l] + 16 + pl, salt, SALT_LEN);
        in[l]  = buf[l];
        len[l] = (uint32_t)(16 + pl + SALT_LEN);
    }
    md5_batch4(in, len, count, digests);
    for (int l = 0; l < count; l++) memcpy(key[l] + 16, digests[l], 16);

    /* Round 3 skipped (IV not needed by padding check) */
    (void)iv;
}

#endif /* HAVE_ARM_NEON */

/* ============================================================
 *  KDF: generic EVP_BytesToKey for any OpenSSL digest
 * ============================================================ */
static void evp_bytes_to_key_generic(const EVP_MD *md,
                                      const unsigned char *pw, int pwlen,
                                      const unsigned char *salt, int saltlen,
                                      int key_len, int iv_len,
                                      unsigned char *key, unsigned char *iv)
{
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned char prev[EVP_MAX_MD_SIZE];
    int prevlen = 0, have = 0, need = key_len + iv_len;

    while (have < need) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        EVP_DigestInit_ex(ctx, md, NULL);
        if (prevlen) EVP_DigestUpdate(ctx, prev, prevlen);
        EVP_DigestUpdate(ctx, pw, pwlen);
        EVP_DigestUpdate(ctx, salt, saltlen);
        unsigned int outlen = 0;
        EVP_DigestFinal_ex(ctx, d, &outlen);
        EVP_MD_CTX_free(ctx);

        memcpy(prev, d, outlen);
        prevlen = (int)outlen;

        int take = need - have;
        if (take > (int)outlen) take = (int)outlen;
        memcpy(have < key_len ? key + have : iv + (have - key_len), d, take);
        have += take;
    }
}

/* ============================================================
 *  Validators
 * ============================================================ */
static int looks_random(const unsigned char *pt, size_t len) {
    if (len < 64) return 0;
    size_t scan = len < 8192 ? len : 8192;
    uint8_t seen[256] = {0};
    for (size_t i = 0; i < scan; i++) seen[pt[i]] = 1;
    int distinct = 0;
    for (int i = 0; i < 256; i++) distinct += seen[i];
    /* Random 8 KB has ~250 distinct bytes; text has 60-110. */
    return scan >= 1024 && distinct > 230;
}

static int validate_generic(const unsigned char *pt, size_t len) {
    if (len == 0) return 0;

    /* Magic bytes — highest confidence, bypass entropy gate. */
    if (len >= 262 && memcmp(pt + 257, "ustar", 5) == 0) return 1;
    if (len >= 4   && memcmp(pt, "XMLC", 4) == 0) return 1;
    if (len >= 2   && pt[0] == 0x1f && pt[1] == 0x8b) return 1;
    if (len >= 2   && pt[0] == 0x78 &&
        (pt[1] == 0x01 || pt[1] == 0x9c || pt[1] == 0xda || pt[1] == 0x5e)) return 1;
    if (len >= 7 && (memcmp(pt, "<?xml",   5) == 0 ||
                     memcmp(pt, "<config", 7) == 0 ||
                     memcmp(pt, "<router", 7) == 0)) return 1;

    /* Entropy gate — reject obvious random bytes before heuristics. */
    if (looks_random(pt, len)) return 0;

    /* Heuristics. */
    size_t scan = len < 4096 ? len : 4096;
    size_t zeros = 0, printable = 0;
    for (size_t i = 0; i < scan; i++) {
        if (pt[i] == 0) zeros++;
        else if (pt[i] >= 32 && pt[i] < 127) printable++;
    }
    if (printable * 100 >= scan * 70) return 1;
    if (zeros * 20 >= scan) return 1;
    return 0;
}

/* ============================================================
 *  Padding checks
 * ============================================================ */
static int check_padding_evp(const EVP_CIPHER *cipher,
                              const unsigned char *ct, size_t ctlen,
                              const unsigned char *key)
{
    size_t bs = (size_t)EVP_CIPHER_block_size(cipher);
    if (bs == 0 || ctlen < bs * 2 || (ctlen % bs) != 0) return 0;

    unsigned char iv_last[32];
    memcpy(iv_last, ct + ctlen - bs * 2, bs);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return 0;

    int outlen = 0, ok = 0;
    unsigned char last_block[32];

    if (EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv_last) == 1) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        if (EVP_DecryptUpdate(ctx, last_block, &outlen,
                              ct + ctlen - bs, (int)bs) == 1
            && (size_t)outlen == bs) {
            unsigned char pad = last_block[bs - 1];
            if (pad >= 1 && pad <= (unsigned char)bs) {
                ok = 1;
                for (size_t i = 0; i < pad; i++)
                    if (last_block[bs - 1 - i] != pad) { ok = 0; break; }
            }
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static inline int check_padding_with_plan(const crypto_plan_t *plan,
                                           const unsigned char *ct, size_t ctlen,
                                           const unsigned char *key)
{
    /* Fast path is AES-128/256 specific and hardcodes 16-byte blocks. */
    if (plan->fast_pad_check && plan->block_size == 16 &&
        ctlen >= 32 && (ctlen % 16) == 0)
        return plan->fast_pad_check(ct + ctlen - 32, ct + ctlen - 16, key);
    return check_padding_evp(plan->cipher, ct, ctlen, key);
}

/* ============================================================
 *  Full password attempt under a plan
 * ============================================================ */
static int try_password_with_plan(const crypto_plan_t *plan,
                                   const unsigned char *ct, size_t ctlen,
                                   const unsigned char *salt, size_t salt_len,
                                   const char *pw,
                                   unsigned char **out_plain, int *out_len,
                                   int *padding_ok)
{
    if (padding_ok) *padding_ok = 0;

    int key_len = plan->cipher_bits / 8;
    int iv_len  = (int)plan->block_size;
    unsigned char key[KEY_LEN] = {0};
    unsigned char iv[IV_LEN] = {0};

    if (plan->pbkdf2_iters > 0) {
        /* PBKDF2-HMAC: derive key_len + iv_len bytes in one shot. */
        unsigned char derived[KEY_LEN + IV_LEN];
        if (PKCS5_PBKDF2_HMAC(pw, (int)strlen(pw),
                              salt, (int)salt_len,
                              plan->pbkdf2_iters,
                              plan->md,
                              key_len + iv_len,
                              derived) != 1)
            return 0;
        memcpy(key, derived, key_len);
        memcpy(iv,  derived + key_len, iv_len);
    } else {
        evp_bytes_to_key_generic(plan->md, (const unsigned char *)pw,
                                 (int)strlen(pw), salt, (int)salt_len,
                                 key_len, iv_len, key, iv);
    }

    int pad_ok = check_padding_with_plan(plan, ct, ctlen, key);
    if (padding_ok) *padding_ok = pad_ok;
    if (!pad_ok) return 0;

    unsigned char *out = malloc(ctlen + 32);
    if (!out) return 0;
    int plen = 0;
    int decrypted = 0;

#ifdef HAVE_X86
    if (g_hw.aesni_usable && plan->block_size == 16 && (ctlen % 16) == 0) {
        if (plan->cipher_bits == 256) {
            aesni_cbc_decrypt_256(ct, ctlen, key, iv, out);
            int pad = out[ctlen - 1];
            if (pad >= 1 && pad <= 16) { plen = (int)ctlen - pad; decrypted = 1; }
        } else if (plan->cipher_bits == 128) {
            aesni_cbc_decrypt_128(ct, ctlen, key, iv, out);
            int pad = out[ctlen - 1];
            if (pad >= 1 && pad <= 16) { plen = (int)ctlen - pad; decrypted = 1; }
        }
        if (!decrypted) { free(out); return 0; }
    }
#endif
#if defined(HAVE_ARM_NEON)
    if (g_hw.arm_aes_usable && plan->block_size == 16 && (ctlen % 16) == 0) {
        if (plan->cipher_bits == 256) {
            arm_cbc_decrypt_256(ct, ctlen, key, iv, out);
            int pad = out[ctlen - 1];
            if (pad >= 1 && pad <= 16) { plen = (int)ctlen - pad; decrypted = 1; }
        } else if (plan->cipher_bits == 128) {
            arm_cbc_decrypt_128(ct, ctlen, key, iv, out);
            int pad = out[ctlen - 1];
            if (pad >= 1 && pad <= 16) { plen = (int)ctlen - pad; decrypted = 1; }
        }
        if (!decrypted) { free(out); return 0; }
    }
#endif
    if (!decrypted) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        if (!ctx) { free(out); return 0; }

        int outlen = 0, tmplen = 0;
        if (EVP_DecryptInit_ex(ctx, plan->cipher, NULL, key, iv) == 1 &&
            EVP_DecryptUpdate(ctx, out, &outlen, ct, (int)ctlen) == 1 &&
            EVP_DecryptFinal_ex(ctx, out + outlen, &tmplen) == 1) {
            plen = outlen + tmplen;
        } else {
            EVP_CIPHER_CTX_free(ctx);
            free(out);
            return 0;
        }
        EVP_CIPHER_CTX_free(ctx);
    }

    if (!plan->validate(out, plen)) {
        free(out);
        return 0;
    }
    if (out_plain) *out_plain = out;
    else           free(out);
    if (out_len) *out_len = plen;
    return 1;
}

/* ============================================================
 *  Worker — plan-aware, AVX2 only for the SIMD-enabled plan
 * ============================================================ */
typedef struct {
    const crypto_plan_t *plan;
    char *wdata;              /* mmap'd wordlist data */
    size_t *line_offsets;     /* offset of each line */
    size_t *line_lengths;     /* length of each line */
    size_t count;
} worker_arg_t;

static void *worker(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    const crypto_plan_t *plan = wa->plan;
    size_t   count = wa->count;
    int      batch = g_hw.batch;

#ifdef HAVE_X86
    if (plan->has_avx2_md5_kdf && g_hw.avx2_usable) {
        while (!atomic_load(&g_found)) {
            size_t start = atomic_fetch_add(&g_next_idx, 8);
            if (start >= count) break;
            size_t end = start + 8;
            if (end > count) end = count;
            int n = (int)(end - start);

            char word_bufs[8][512];
            char *pws[8];
            for (int l = 0; l < 8; l++) {
                if (l < n) {
                    size_t len = wa->line_lengths[start + l];
                    if (len >= 512) len = 511;
                    memcpy(word_bufs[l], wa->wdata + wa->line_offsets[start + l], len);
                    word_bufs[l][len] = 0;
                    pws[l] = word_bufs[l];
                } else {
                    pws[l] = (char *)"";
                }
            }

            unsigned char keys[8][KEY_LEN], ivs[8][IV_LEN];
            evp_bytes_to_key_x8_md5_256(pws, n, g_salt, keys, ivs);

            for (int l = 0; l < n; l++) {
                if (atomic_load(&g_found)) return NULL;

                int pad_ok = check_padding_with_plan(plan, g_ct, g_ctlen, keys[l]);
                if (!pad_ok) {
                    atomic_fetch_add(&g_tested, 1);
                    continue;
                }
                unsigned char *plain = NULL;
                int plen = 0, dummy = 0;
                if (try_password_with_plan(plan, g_ct, g_ctlen, g_salt, g_salt_len,
                                            pws[l], &plain, &plen, &dummy)) {
                    pthread_mutex_lock(&g_mutex);
                    if (!atomic_load(&g_found)) {
                        strncpy(g_found_pw, pws[l], sizeof(g_found_pw) - 1);
                        atomic_store(&g_found, 1);
                    }
                    pthread_mutex_unlock(&g_mutex);
                    free(plain);
                    return NULL;
                }
                atomic_fetch_add(&g_fp_count, 1);
                atomic_fetch_add(&g_tested, 1);
            }
        }
        return NULL;
    }
#endif

#if defined(HAVE_ARM_NEON)
    if (plan->has_avx2_md5_kdf && g_hw.neon_usable) {
        while (!atomic_load(&g_found)) {
            size_t start = atomic_fetch_add(&g_next_idx, 4);
            if (start >= count) break;
            size_t end = start + 4;
            if (end > count) end = count;
            int n = (int)(end - start);

            char word_bufs[4][512];
            char *pws[4];
            for (int l = 0; l < 4; l++) {
                if (l < n) {
                    size_t len = wa->line_lengths[start + l];
                    if (len >= 512) len = 511;
                    memcpy(word_bufs[l], wa->wdata + wa->line_offsets[start + l], len);
                    word_bufs[l][len] = 0;
                    pws[l] = word_bufs[l];
                } else {
                    pws[l] = (char *)"";
                }
            }

            unsigned char keys[4][KEY_LEN], ivs[4][IV_LEN];
            evp_bytes_to_key_x4_md5_256(pws, n, g_salt, keys, ivs);

            for (int l = 0; l < n; l++) {
                if (atomic_load(&g_found)) return NULL;

                int pad_ok = check_padding_with_plan(plan, g_ct, g_ctlen, keys[l]);
                if (!pad_ok) {
                    atomic_fetch_add(&g_tested, 1);
                    continue;
                }
                unsigned char *plain = NULL;
                int plen = 0, dummy = 0;
                if (try_password_with_plan(plan, g_ct, g_ctlen, g_salt, g_salt_len,
                                            pws[l], &plain, &plen, &dummy)) {
                    pthread_mutex_lock(&g_mutex);
                    if (!atomic_load(&g_found)) {
                        strncpy(g_found_pw, pws[l], sizeof(g_found_pw) - 1);
                        atomic_store(&g_found, 1);
                    }
                    pthread_mutex_unlock(&g_mutex);
                    free(plain);
                    return NULL;
                }
                atomic_fetch_add(&g_fp_count, 1);
                atomic_fetch_add(&g_tested, 1);
            }
        }
        return NULL;
    }
#endif

    /* Scalar path — used by all non-SIMD plans. */
    while (!atomic_load(&g_found)) {
        size_t start = atomic_fetch_add(&g_next_idx, batch);
        if (start >= count) break;
        size_t end = start + batch;
        if (end > count) end = count;

        char word_buf[512];
        for (size_t i = start; i < end; i++) {
            if (atomic_load(&g_found)) return NULL;

            size_t len = wa->line_lengths[i];
            if (len >= 512) len = 511;
            memcpy(word_buf, wa->wdata + wa->line_offsets[i], len);
            word_buf[len] = 0;

            int pad_ok = 0;
            if (try_password_with_plan(plan, g_ct, g_ctlen, g_salt, g_salt_len,
                                        word_buf, NULL, NULL, &pad_ok)) {
                pthread_mutex_lock(&g_mutex);
                if (!atomic_load(&g_found)) {
                    strncpy(g_found_pw, word_buf, sizeof(g_found_pw) - 1);
                    atomic_store(&g_found, 1);
                }
                pthread_mutex_unlock(&g_mutex);
                return NULL;
            }
            if (pad_ok) atomic_fetch_add(&g_fp_count, 1);
            atomic_fetch_add(&g_tested, 1);
        }
    }
    return NULL;
}

/* ============================================================
 *  Progress bar
 * ============================================================ */
static int term_width(void) {
    const char *cols = getenv("COLUMNS");
    if (cols) { int w = atoi(cols); if (w >= 60) return w; }
    return 80;
}

static void render_progress(void) {
    static time_t        last_time   = 0;
    static unsigned long last_tested = 0;
    static double        speed_ema   = 0;

    time_t now = time(NULL);
    unsigned long tested = atomic_load(&g_tested);
    unsigned long fps    = atomic_load(&g_fp_count);

    if (last_time != 0) {
        double dt = difftime(now, last_time);
        if (dt >= 0.2) {
            double inst = (tested - last_tested) / dt;
            speed_ema = (speed_ema == 0) ? inst
                                          : (0.7 * speed_ema + 0.3 * inst);
            last_time = now;
            last_tested = tested;
        }
    } else { last_time = now; last_tested = tested; }

    double frac = g_total_words > 0
                  ? (double)tested / (double)g_total_words : 0.0;
    if (frac > 1.0) frac = 1.0;
    if (frac < 0.0) frac = 0.0;

    int width = term_width();
    int bar_w = width - 70;
    if (bar_w < 16) bar_w = 16;
    if (bar_w > 40) bar_w = 40;

    int filled = (int)(frac * bar_w);
    char bar[64];
    for (int i = 0; i < bar_w; i++) bar[i] = (i < filled) ? '#' : '.';
    bar[bar_w] = 0;

    double eta = 0;
    if (speed_ema > 0 && g_total_words > tested)
        eta = (double)(g_total_words - tested) / speed_ema;
    int eta_m = (int)(eta / 60);
    int eta_s = (int)eta % 60;

    char speed_str[32];
    if      (speed_ema >= 1e6) snprintf(speed_str, sizeof(speed_str), "%.2fM/s", speed_ema / 1e6);
    else if (speed_ema >= 1e3) snprintf(speed_str, sizeof(speed_str), "%.1fK/s", speed_ema / 1e3);
    else                       snprintf(speed_str, sizeof(speed_str), "%.0f/s",  speed_ema);

    fprintf(stderr,
            "\r" CLR_BOLD "[" CLR_RESET CLR_GREEN "%s" CLR_RESET CLR_BOLD "]" CLR_RESET
            " %5.1f%% | " CLR_CYAN "%lu" CLR_RESET "/%zu"
            " | " CLR_YELLOW "%s" CLR_RESET
            " | ETA %02d:%02d"
            " | plan %d/%d wl %d/%d",
            bar, frac * 100.0, tested, g_total_words,
            speed_str, eta_m, eta_s,
            atomic_load(&g_plan_index), g_plan_count,
            atomic_load(&g_wl_index), g_wl_count);
    if (fps) fprintf(stderr, CLR_DIM " | fp:%lu" CLR_RESET, fps);
    fprintf(stderr, "   ");
    fflush(stderr);
}

static void *progress_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_done)) {
        render_progress();
        struct timespec ts = {0, 500000000};
        nanosleep(&ts, NULL);
    }
    return NULL;
}

/* ============================================================
 *  Wordlist fetch
 * ============================================================ */
static int url_is_safe(const char *u) {
    for (const char *p = u; *p; p++)
        if (*p == '\'' || *p == '`' || *p == '$' || *p == '\n' || *p == '\r')
            return 0;
    return 1;
}

static int fetch_wordlist(const char *url, const char *dest) {
    if (!url_is_safe(url)) {
        fprintf(stderr, "    [!] Unsafe URL rejected: %s\n", url);
        return 0;
    }
    printf("[*] Fetching: %s\n", url);
    fflush(stdout);

    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "curl -fsSL --max-time 120 --retry 2 -o '%s' '%s' 2>/dev/null",
             dest, url);
    if (system(cmd) == 0) {
        FILE *f = fopen(dest, "r");
        if (f) {
            fseek(f, 0, SEEK_END); long sz = ftell(f); fclose(f);
            if (sz > 0) { printf("    [ok] %ld bytes (curl)\n", sz); return 1; }
        }
    }
    snprintf(cmd, sizeof(cmd),
             "wget -q --timeout=60 --tries=2 -O '%s' '%s' 2>/dev/null",
             dest, url);
    if (system(cmd) == 0) {
        FILE *f = fopen(dest, "r");
        if (f) {
            fseek(f, 0, SEEK_END); long sz = ftell(f); fclose(f);
            if (sz > 0) { printf("    [ok] %ld bytes (wget)\n", sz); return 1; }
        }
    }
    FILE *src = fopen(url, "r");
    if (src) {
        FILE *dst = fopen(dest, "w");
        if (dst) {
            char buf[8192]; size_t n; long total = 0;
            while ((n = fread(buf, 1, sizeof(buf), src)) > 0) {
                fwrite(buf, 1, n, dst); total += (long)n;
            }
            fclose(dst); fclose(src);
            printf("    [ok] local file, %ld bytes\n", total);
            return total > 0;
        }
        fclose(src);
    }
    fprintf(stderr, "    [!] Could not fetch: %s\n", url);
    return 0;
}

/* ============================================================
 *  Save & preview
 * ============================================================ */
static void save_and_preview(const char *pw, const crypto_plan_t *plan,
                              unsigned char *plain, int plen)
{
    FILE *out = fopen("decrypted_backup.bin", "wb");
    if (!out) { perror("fopen output"); return; }
    fwrite(plain, 1, plen, out);
    fclose(out);

    FILE *pwf = fopen("found_password.txt", "w");
    if (pwf) {
        fprintf(pwf, "%s\n", pw);
        fprintf(pwf, "# plan: %s\n", plan ? plan->id : "unknown");
        fclose(pwf);
    }

    printf(CLR_GREEN "[+] Saved %d bytes to decrypted_backup.bin" CLR_RESET "\n", plen);
    printf(CLR_GREEN "[+] Saved password to found_password.txt" CLR_RESET "\n");

    printf("\n[+] Preview (first 200 bytes):\n  ");
    int p = plen < 200 ? plen : 200;
    for (int i = 0; i < p; i++) {
        unsigned char c = plain[i];
        if (c >= 32 && c < 127) putchar(c);
        else if (c == '\n' || c == '\r' || c == '\t') putchar(c);
        else printf("\\x%02x", c);
    }
    printf("\n\n");

    if (plen >= 262 && memcmp(plain + 257, "ustar", 5) == 0)
        printf("[i] Format: TAR → tar -xvf decrypted_backup.bin\n");
    else if (plen >= 5 && memcmp(plain, "<?xml", 5) == 0)
        printf("[i] Format: XML → grep -a -i pass decrypted_backup.bin\n");
    else if (plen >= 4 && memcmp(plain, "XMLC", 4) == 0)
        printf("[i] Format: XMLC (Arris config) → look for sysAdminPassword\n");
    else if (plen >= 2 && plain[0] == 0x1f && plain[1] == 0x8b)
        printf("[i] Format: gzip → gunzip -c decrypted_backup.bin > out\n");
    else
        printf("[i] Format: binary → strings decrypted_backup.bin | grep -iE 'admin|pass'\n");
}

/* ============================================================
 *  Container / plan detection
 * ============================================================ */
static int detect_plans(const unsigned char *data, size_t dlen,
                         const crypto_plan_t **out, int max_out)
{
    int n = 0;
    for (int i = 0; i < g_plan_count; i++) {
        const crypto_plan_t *p = &g_plans[i];
        size_t need = p->container_header_len + p->salt_len;
        if (dlen < need) continue;
        if (p->container_magic &&
            memcmp(data, p->container_magic, p->container_header_len) != 0)
            continue;
        size_t ctlen = dlen - need;
        size_t bs = p->block_size ? p->block_size : 16;
        if (ctlen < bs * 2 || (ctlen % bs) != 0) continue;
        if (n < max_out) out[n++] = p;
    }
    return n;
}

/* ============================================================
 *  --self-test — known-answer tests for the crypto core
 * ============================================================ */
static int cmd_self_test(void) {
    int failures = 0;
    printf(CLR_BOLD "\n── Self-test ───────────────────────────────────────────────────────" CLR_RESET "\n\n");

    /* --- MD5 KAT (RFC 1321) --- */
    {
        unsigned char d[16];
        const unsigned char expect[16] = {
            0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,
            0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72
        };
        MD5((const unsigned char *)"abc", 3, d);
        if (memcmp(d, expect, 16) == 0)
            printf("  [PASS] MD5(\"abc\") = 900150983cd24fb0d6963f7d28e17f72\n");
        else { printf("  [FAIL] MD5(\"abc\")\n"); failures++; }
    }

    /* --- AES-128-CBC KAT (NIST SP 800-38A F.2.1) --- */
    {
        const unsigned char key[16] = {
            0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
            0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
        };
        const unsigned char iv[16] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
            0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
        };
        const unsigned char pt[16] = {
            0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
            0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
        };
        const unsigned char ct[16] = {
            0x76,0x49,0xab,0xac,0x81,0x19,0xb2,0x46,
            0xce,0xe9,0x8e,0x9b,0x12,0xe9,0x19,0x7d
        };
        unsigned char out[16];
#ifdef HAVE_X86
        if (g_hw.aesni_usable) {
            aesni_cbc_decrypt_128(ct, 16, key, iv, out);
        } else
#endif
        {
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            int ol = 0, tl = 0;
            EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_DecryptUpdate(ctx, out, &ol, ct, 16);
            EVP_DecryptFinal_ex(ctx, out + ol, &tl);
            EVP_CIPHER_CTX_free(ctx);
        }
        if (memcmp(out, pt, 16) == 0)
            printf("  [PASS] AES-128-CBC (NIST SP 800-38A F.2.1)\n");
        else { printf("  [FAIL] AES-128-CBC\n"); failures++; }
    }

    /* --- AES-256-CBC KAT (NIST SP 800-38A F.2.5) --- */
    {
        const unsigned char key[32] = {
            0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
            0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
            0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
            0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
        };
        const unsigned char iv[16] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
            0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
        };
        const unsigned char pt[16] = {
            0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
            0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
        };
        const unsigned char ct[16] = {
            0xf5,0x8c,0x4c,0x04,0xd6,0xe5,0xf1,0xba,
            0x77,0x9e,0xab,0xfb,0x5f,0x7b,0xfb,0xd6
        };
        unsigned char out[16];
#ifdef HAVE_X86
        if (g_hw.aesni_usable) {
            aesni_cbc_decrypt_256(ct, 16, key, iv, out);
        } else
#endif
        {
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            int ol = 0, tl = 0;
            EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_DecryptUpdate(ctx, out, &ol, ct, 16);
            EVP_DecryptFinal_ex(ctx, out + ol, &tl);
            EVP_CIPHER_CTX_free(ctx);
        }
        if (memcmp(out, pt, 16) == 0)
            printf("  [PASS] AES-256-CBC (NIST SP 800-38A F.2.5)\n");
        else { printf("  [FAIL] AES-256-CBC\n"); failures++; }
    }

    /* --- EVP_BytesToKey(MD5): our implementation vs OpenSSL's --- */
    {
        const char *pw = "test-password";
        unsigned char salt[8] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08};
        unsigned char key_ours[32] = {0}, iv_ours[16] = {0};
        unsigned char key_evp[32]  = {0}, iv_evp[16]  = {0};

        evp_bytes_to_key_generic(EVP_md5(), (const unsigned char *)pw,
                                  (int)strlen(pw), salt, 8,
                                  32, 16, key_ours, iv_ours);

        EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), salt,
                       (const unsigned char *)pw, (int)strlen(pw),
                       1, key_evp, iv_evp);

        if (memcmp(key_ours, key_evp, 32) == 0 &&
            memcmp(iv_ours, iv_evp, 16) == 0)
            printf("  [PASS] EVP_BytesToKey(MD5) matches OpenSSL\n");
        else { printf("  [FAIL] EVP_BytesToKey(MD5)\n"); failures++; }
    }

    /* --- PBKDF2 availability --- */
    {
        unsigned char derived[48];
        int rv = PKCS5_PBKDF2_HMAC("password", 8,
                                   (const unsigned char *)"salt", 4,
                                   1000, EVP_sha256(), 48, derived);
        if (rv == 1)
            printf("  [PASS] PKCS5_PBKDF2_HMAC callable\n");
        else { printf("  [FAIL] PKCS5_PBKDF2_HMAC\n"); failures++; }
    }

    /* --- AVX2 MD5 ×8 vs scalar MD5 --- */
#ifdef HAVE_X86
    if (g_hw.avx2_usable) {
        const uint8_t *in[8];
        uint32_t len[8];
        uint8_t out[8][16];
        uint8_t ref[8][16];
        const char *msg = "hello world";
        for (int l = 0; l < 8; l++) {
            in[l]  = (const uint8_t *)msg;
            len[l] = 11;
        }
        int nb = md5_common_nblocks(len, 8);
        md5_x8(in, len, nb, out);
        for (int l = 0; l < 8; l++)
            MD5(in[l], len[l], ref[l]);
        int ok = 1;
        for (int l = 0; l < 8; l++)
            if (memcmp(out[l], ref[l], 16) != 0) ok = 0;
        if (ok) printf("  [PASS] AVX2 MD5 ×8 matches scalar MD5\n");
        else { printf("  [FAIL] AVX2 MD5 ×8\n"); failures++; }
    } else {
        printf("  [SKIP] AVX2 MD5 ×8 (no AVX2 on this CPU)\n");
    }
#endif

    /* --- EVP_BytesToKey(SHA-256): our implementation vs OpenSSL's --- */
    {
        const char *pw = "test-password";
        unsigned char salt[8] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08};
        unsigned char key_ours[32] = {0}, iv_ours[16] = {0};
        unsigned char key_evp[32]  = {0}, iv_evp[16]  = {0};

        evp_bytes_to_key_generic(EVP_sha256(), (const unsigned char *)pw,
                                  (int)strlen(pw), salt, 8,
                                  32, 16, key_ours, iv_ours);

        EVP_BytesToKey(EVP_aes_256_cbc(), EVP_sha256(), salt,
                       (const unsigned char *)pw, (int)strlen(pw),
                       1, key_evp, iv_evp);

        if (memcmp(key_ours, key_evp, 32) == 0 &&
            memcmp(iv_ours, iv_evp, 16) == 0)
            printf("  [PASS] EVP_BytesToKey(SHA-256) matches OpenSSL\n");
        else { printf("  [FAIL] EVP_BytesToKey(SHA-256)\n"); failures++; }
    }

    /* --- PBKDF2-HMAC-SHA256 known vector (c=1) --- */
    {
        unsigned char derived[32];
        int rv = PKCS5_PBKDF2_HMAC("password", 8,
                                   (const unsigned char *)"salt", 4,
                                   1, EVP_sha256(), 32, derived);
        const unsigned char expect[32] = {
            0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c,
            0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
            0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
            0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b
        };
        if (rv == 1 && memcmp(derived, expect, 32) == 0)
            printf("  [PASS] PBKDF2-HMAC-SHA256 (c=1) matches RFC vector\n");
        else { printf("  [FAIL] PBKDF2-HMAC-SHA256\n"); failures++; }
    }

#if defined(HAVE_ARM_NEON)
    if (g_hw.neon_usable) {
        const uint8_t *in[4];
        uint32_t len[4];
        uint8_t out[4][16];
        uint8_t ref[4][16];
        const char *msg = "hello world";
        for (int l = 0; l < 4; l++) {
            in[l]  = (const uint8_t *)msg;
            len[l] = 11;
        }
        int nb = md5_common_nblocks4(len, 4);
        md5_x4(in, len, nb, out);
        for (int l = 0; l < 4; l++)
            MD5(in[l], len[l], ref[l]);
        int ok = 1;
        for (int l = 0; l < 4; l++)
            if (memcmp(out[l], ref[l], 16) != 0) ok = 0;
        if (ok) printf("  [PASS] NEON MD5 ×4 matches scalar MD5\n");
        else { printf("  [FAIL] NEON MD5 ×4\n"); failures++; }
    } else {
        printf("  [SKIP] NEON MD5 ×4 (no NEON on this CPU)\n");
    }

    if (g_hw.arm_aes_usable) {
        const unsigned char key[32] = {
            0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,
            0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81,
            0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,
            0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
        };
        const unsigned char iv[16] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
            0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
        };
        const unsigned char pt[16] = {
            0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
            0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
        };
        const unsigned char ct[16] = {
            0xf5,0x8c,0x4c,0x04,0xd6,0xe5,0xf1,0xba,
            0x77,0x9e,0xab,0xfb,0x5f,0x7b,0xfb,0xd6
        };
        unsigned char out[16];
        arm_cbc_decrypt_256(ct, 16, key, iv, out);
        if (memcmp(out, pt, 16) == 0)
            printf("  [PASS] ARM AES-256-CBC via AES_KEY (NIST SP 800-38A F.2.5)\n");
        else { printf("  [FAIL] ARM AES-256-CBC\n"); failures++; }
    }
#endif

    if (failures == 0)
        printf(CLR_GREEN "\n[+] All self-tests passed." CLR_RESET "\n\n");
    else
        printf(CLR_RED "\n[-] %d self-test(s) failed." CLR_RESET "\n\n", failures);
    return failures ? 1 : 0;
}

/* ============================================================
 *  --bench — SIMD MD5 KDF throughput comparison
 * ============================================================ */
static int cmd_bench(void) {
    printf(CLR_BOLD "\n── Bench ───────────────────────────────────────────────────────────" CLR_RESET "\n\n");

    int iters = 200000;
    unsigned char salt[8] = {0};

#ifdef HAVE_X86
    if (g_hw.avx2_usable) {
        double t0 = (double)clock() / CLOCKS_PER_SEC;
        for (int i = 0; i < iters / 8; i++) {
            char *pws[8] = {(char*)"a",(char*)"b",(char*)"c",(char*)"d",
                            (char*)"e",(char*)"f",(char*)"g",(char*)"h"};
            unsigned char keys[8][KEY_LEN], ivs[8][IV_LEN];
            evp_bytes_to_key_x8_md5_256(pws, 8, salt, keys, ivs);
        }
        double t1 = (double)clock() / CLOCKS_PER_SEC;
        printf("  AVX2 MD5 ×8:   %.2f M/s\n", (iters / (t1 - t0)) / 1e6);
    }
#endif

#if defined(HAVE_ARM_NEON)
    if (g_hw.neon_usable) {
        double t0 = (double)clock() / CLOCKS_PER_SEC;
        for (int i = 0; i < iters / 4; i++) {
            char *pws[4] = {(char*)"a",(char*)"b",(char*)"c",(char*)"d"};
            unsigned char keys[4][KEY_LEN], ivs[4][IV_LEN];
            evp_bytes_to_key_x4_md5_256(pws, 4, salt, keys, ivs);
        }
        double t1 = (double)clock() / CLOCKS_PER_SEC;
        printf("  NEON MD5 ×4:   %.2f M/s\n", (iters / (t1 - t0)) / 1e6);
    }
#endif

    {
        double t0 = (double)clock() / CLOCKS_PER_SEC;
        for (int i = 0; i < iters; i++) {
            unsigned char key[KEY_LEN], iv[IV_LEN];
            evp_bytes_to_key_generic(EVP_md5(), (const unsigned char *)"test",
                                     4, salt, 8, 32, 16, key, iv);
        }
        double t1 = (double)clock() / CLOCKS_PER_SEC;
        printf("  Scalar MD5:    %.2f M/s\n", (iters / (t1 - t0)) / 1e6);
    }

    printf("\n");
    return 0;
}

/* ============================================================
 *  --list-plans
 * ============================================================ */
static void cmd_list_plans(void) {
    printf(CLR_BOLD "Registered plans (%d):" CLR_RESET "\n\n", g_plan_count);
    for (int i = 0; i < g_plan_count; i++) {
        const crypto_plan_t *p = &g_plans[i];
        printf("  %-26s  %s\n", p->id, p->description);
        printf("  %-26s  cipher=AES-%d-CBC  md=%s  SIMD-MD5=%s  fast-pad=%s\n",
               "",
               p->cipher_bits,
               EVP_MD_name(p->md),
               p->has_avx2_md5_kdf ? "yes" : "no",
               p->fast_pad_check ? "yes" : "no");
        printf("\n");
    }
    printf("Modes:\n");
    printf("  --info <file>              detection report + sample diagnostic\n");
    printf("  --self-test                KAT self-test of the crypto core\n");
    printf("  --plan-id <id> <file> ...  pin one plan, skip detection\n");
    printf("  --plans all <file> ...     try wordlist against every matching plan\n");
    printf("  --iterations N             PBKDF2 iteration count (overrides sweep)\n");
    printf("  --resume                   resume from .arris_brute.resume\n");
    printf("  (default) <file> ...       auto: built-ins × plans → lock in or fall back\n");
}


static const char *const g_builtin[] = {
    "Sercomm", "6", "Arris", "arris", "ARRIS", "password", "admin",
    "router", "Router", "root", "1234", "12345", "123456", "12345678",
    "admin123", "password123", "ArrisRouter", "sercomm",
    "Motorola", "motorola", "MOTO", "moto",
    "Comcast", "comcast", "XFinity", "xfinity",
    "spectrum", "Spectrum", "cox", "Cox", "charter", "Charter",
    "wireless", "Wireless", "WIRELESS", "WiFi", "wifi", "WIFI",
    "home", "Home", "setup", "Setup", "support", "Support",
    "service", "Service", "default", "Default", "guest", "Guest",
    "changeme", NULL
};

/* ============================================================
 *  --info
 * ============================================================ */
static void cmd_info(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return; }
    fseek(f, 0, SEEK_END); long fsize = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *data = malloc(fsize);
    if (!data) { fclose(f); return; }
    if ((long)fread(data, 1, fsize, f) != fsize) { fclose(f); free(data); return; }
    fclose(f);

    printf(CLR_BOLD "\n── File ────────────────────────────────────────────────────────────" CLR_RESET "\n");
    printf("Path:  %s\n", path);
    printf("Size:  %ld bytes\n", fsize);

    printf(CLR_BOLD "\n── Container ───────────────────────────────────────────────────────" CLR_RESET "\n");
    const crypto_plan_t *matching[MAX_PLANS];
    int nmatch = detect_plans(data, (size_t)fsize, matching, MAX_PLANS);

    if (nmatch == 0) {
        printf(CLR_RED "No known container magic matches this file." CLR_RESET "\n");
        printf("Known containers:\n");
        for (int i = 0; i < g_plan_count; i++) {
            const crypto_plan_t *p = &g_plans[i];
            if (p->container_magic)
                printf("  %s  (%zu-byte header + %zu-byte salt)\n",
                       p->container_magic, p->container_header_len, p->salt_len);
        }
        printf("\n" CLR_RED "[!] This file's format is not in the current catalog." CLR_RESET "\n");
        printf("    If it's a vendor-specific format (Asus .CFG, Netgear PBKDF2,\n");
        printf("    MikroTik, etc.), you need a plan entry for that vendor.\n");
        free(data);
        return;
    }

    printf("Magic:       %s (%zu-byte header + %zu-byte salt)\n",
           matching[0]->container_magic,
           matching[0]->container_header_len,
           matching[0]->salt_len);

    printf("Salt (hex):  ");
    for (size_t i = 0; i < matching[0]->salt_len && i < 32; i++)
        printf("%02x", data[matching[0]->container_header_len + i]);
    printf("\n");

    size_t ctlen = (size_t)fsize - matching[0]->container_header_len - matching[0]->salt_len;
    printf("Ciphertext:  %zu bytes  (%zu blocks)\n", ctlen, ctlen / 16);

    printf(CLR_BOLD "\n── Candidate plans ─────────────────────────────────────────────────" CLR_RESET "\n");
    printf("The %s container does not record which digest or AES size was used,\n",
           matching[0]->container_magic);
    printf("so all %d plans below match and must be tried.\n\n", nmatch);
    for (int i = 0; i < nmatch; i++) {
        printf("  [%d] %-26s %s\n", i + 1,
               matching[i]->id, matching[i]->description);
    }

    printf("\n" CLR_DIM "Recommendation: run in default mode — built-ins are tried against every" CLR_RESET "\n");
    printf(CLR_DIM "matching plan, and on miss the wordlist is tried against all plans." CLR_RESET "\n");
    printf(CLR_DIM "If you know the format, --plan-id <id> skips detection and is faster." CLR_RESET "\n\n");

    /* Sample diagnostic — try every built-in against every matching plan.
     * Structure hits identify the correct plan; padding-only hits are the
     * ~1/256 statistical noise floor of wrong plans. */
    printf(CLR_BOLD "\n── Sample diagnostic ──────────────────────────────────────────────" CLR_RESET "\n");
    printf("Testing built-in candidates against each matching plan.\n");
    printf("A correct plan will produce at least one structure hit.\n\n");

    int n_builtin = 0;
    while (g_builtin[n_builtin]) n_builtin++;

    printf("  %-38s %8s %10s %10s\n",
           "Plan", "Pad", "Struct", "Verdict");
    printf("  %-38s %8s %10s %10s\n",
           "--------------------------------------",
           "-------", "---------", "-------");

    for (int i = 0; i < nmatch; i++) {
        const crypto_plan_t *plan = matching[i];
        size_t hdr  = plan->container_header_len;
        size_t slen = plan->salt_len;
        const unsigned char *salt_p = data + hdr;
        const unsigned char *ct_p   = data + hdr + slen;
        size_t ctlen = (size_t)fsize - hdr - slen;

        int pad_only_hits = 0, struct_hits = 0;

        for (int k = 0; k < n_builtin; k++) {
            int pad_ok = 0;
            unsigned char *plain = NULL;
            int plen = 0;
            if (try_password_with_plan(plan, ct_p, ctlen,
                                        salt_p, slen,
                                        g_builtin[k],
                                        &plain, &plen, &pad_ok)) {
                struct_hits++;
                free(plain);
            } else if (pad_ok) {
                pad_only_hits++;
            }
        }

        int total_pad = pad_only_hits + struct_hits;
        const char *verdict;
        if (struct_hits > 0)                    verdict = "WINNER";
        else if (total_pad > n_builtin / 4)     verdict = "likely";
        else if (total_pad > 0)                 verdict = "unclear";
        else                                    verdict = "no hit";

        printf("  %-38s %8d %10d %10s\n",
               plan->id, total_pad, struct_hits, verdict);
    }
    printf("\n" CLR_DIM "Pad = total valid-padding hits (wrong plans ~N/256 = noise)." CLR_RESET "\n");
    printf(CLR_DIM "Struct > 0 on exactly one plan identifies the format." CLR_RESET "\n\n");

    free(data);
}

/* ============================================================
 *  Resume state — .arris_brute.resume, plain "plan_id wl_idx\n"
 * ============================================================ */
static void save_resume_state(const char *plan_id, int wl_idx) {
    FILE *f = fopen(".arris_brute.resume", "w");
    if (!f) return;
    fprintf(f, "%s %d\n", plan_id, wl_idx);
    fclose(f);
}

static int load_resume_state(char *plan_id_buf, size_t bufsz, int *wl_idx) {
    FILE *f = fopen(".arris_brute.resume", "r");
    if (!f) return 0;
    int rv = fscanf(f, "%63s %d", plan_id_buf, wl_idx);
    fclose(f);
    (void)bufsz;
    return rv == 2;
}

/* Forward declaration for g_builtin (defined immediately below). */
/* ============================================================
 *  Phase 1: built-ins × plans
 * ============================================================ */


static const crypto_plan_t *phase1_builtins(
    const unsigned char *ct, size_t ctlen,
    const unsigned char *salt, size_t salt_len,
    const crypto_plan_t **plans, int nplans,
    int *found, unsigned char **out_plain, int *out_len)
{
    *found = 0;
    for (int i = 0; g_builtin[i]; i++) {
        for (int p = 0; p < nplans; p++) {
            int pad_ok = 0;
            unsigned char *plain = NULL;
            int plen = 0;
            if (try_password_with_plan(plans[p], ct, ctlen, salt, salt_len,
                                        g_builtin[i], &plain, &plen, &pad_ok)) {
                strncpy(g_found_pw, g_builtin[i], sizeof(g_found_pw) - 1);
                *found = 1;
                if (out_plain) *out_plain = plain;
                else free(plain);
                if (out_len) *out_len = plen;
                return plans[p];
            }
        }
    }
    return NULL;
}

/* ============================================================
 *  Wordlist runner: runs one plan against all wordlists
 * ============================================================ */
static int run_plan_on_wordlists(const crypto_plan_t *plan,
                                  char **wordlists, int wl_count,
                                  double *t_start_io,
                                  int start_wl)
{
    for (int w = start_wl; w < wl_count && !atomic_load(&g_found); w++) {
        atomic_store(&g_wl_index, w + 1);

        int fd = open(wordlists[w], O_RDONLY);
        if (fd < 0) continue;

        struct stat st;
        if (fstat(fd, &st) != 0) { close(fd); continue; }

        char *wdata = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (wdata == MAP_FAILED) { close(fd); continue; }

        size_t cap = 100000, count = 0;
        size_t *line_offsets = malloc(cap * sizeof(size_t));
        size_t *line_lengths = malloc(cap * sizeof(size_t));

        size_t pos = 0;
        while (pos < (size_t)st.st_size) {
            size_t lstart = pos;
            while (pos < (size_t)st.st_size && wdata[pos] != '\n') pos++;
            size_t lend = pos;
            while (lend > lstart && wdata[lend - 1] == '\r') lend--;
            if (lend > lstart) {
                if (count >= cap) {
                    cap *= 2;
                    line_offsets = realloc(line_offsets, cap * sizeof(size_t));
                    line_lengths = realloc(line_lengths, cap * sizeof(size_t));
                }
                line_offsets[count] = lstart;
                line_lengths[count] = lend - lstart;
                count++;
            }
            if (pos < (size_t)st.st_size && wdata[pos] == '\n') pos++;
        }

        if (count == 0) {
            munmap(wdata, st.st_size);
            close(fd);
            free(line_offsets);
            free(line_lengths);
            continue;
        }

        atomic_store(&g_next_idx, 0);
        worker_arg_t wa = { plan, wdata, line_offsets, line_lengths, count };

        int nthreads = g_hw.threads;
        if ((size_t)nthreads > count) nthreads = (int)count;

        pthread_t threads[MAX_THREADS];
        for (int t = 0; t < nthreads; t++)
            pthread_create(&threads[t], NULL, worker, &wa);
        for (int t = 0; t < nthreads; t++)
            pthread_join(threads[t], NULL);

        munmap(wdata, st.st_size);
        close(fd);
        free(line_offsets);
        free(line_lengths);

        /* Persist progress so --resume can skip past this wordlist. */
        save_resume_state(plan->id, w);
    }
    (void)t_start_io;
    return atomic_load(&g_found);
}

/* ============================================================
 *  Main
 * ============================================================ */
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);

    /* ---- Parse CLI first, so --iterations can filter plan registration ---- */
    const char *mode = "auto";
    const char *plan_id = NULL;
    const char *file = NULL;
    char **urls = NULL;
    int url_count = 0;
    int iterations_override = 0;
    int use_resume = 0;

    int i = 1;
    while (i < argc) {
        if (strcmp(argv[i], "--list-plans") == 0) { mode = "list-plans"; i++; }
        else if (strcmp(argv[i], "--self-test") == 0) { mode = "self-test"; i++; }
        else if (strcmp(argv[i], "--bench") == 0) { mode = "bench"; i++; }
        else if (strcmp(argv[i], "--info") == 0) { mode = "info"; i++; }
        else if (strcmp(argv[i], "--resume") == 0) { use_resume = 1; i++; }
        else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations_override = atoi(argv[i+1]); i += 2;
        }
        else if (strcmp(argv[i], "--plan-id") == 0 && i + 1 < argc) {
            mode = "plan-id"; plan_id = argv[i+1]; i += 2;
        } else if (strcmp(argv[i], "--plans") == 0 && i + 1 < argc) {
            if (strcmp(argv[i+1], "all") == 0) mode = "all";
            else if (strcmp(argv[i+1], "auto-strict") == 0) mode = "auto";
            else { fprintf(stderr, "Unknown --plans value: %s\n", argv[i+1]); return 1; }
            i += 2;
        } else if (!file) { file = argv[i]; i++; }
        else { break; }
    }
    if (i < argc && file) { urls = &argv[i]; url_count = argc - i; }

    detect_hardware();
    init_plans(iterations_override);

    if (strcmp(mode, "list-plans") == 0) { cmd_list_plans(); return 0; }
    if (strcmp(mode, "self-test") == 0) { return cmd_self_test(); }
    if (strcmp(mode, "bench") == 0) { return cmd_bench(); }

    /* ---- Interactive fallback for missing file ---- */
    char path_buf[1024] = {0};
    if (!file) {
        printf(CLR_BOLD "=== Omni Brute Forcer ===\n" CLR_RESET);
        printf("Router backup file path: ");
        fflush(stdout);
        if (!fgets(path_buf, sizeof(path_buf), stdin)) return 1;
        size_t bl = strlen(path_buf);
        while (bl && (path_buf[bl-1] == '\n' || path_buf[bl-1] == '\r'))
            path_buf[--bl] = 0;
        file = path_buf;
    }
    if (!file || !file[0]) { fprintf(stderr, "No file path.\n"); return 1; }

    if (strcmp(mode, "info") == 0) { cmd_info(file); return 0; }

    /* ---- Load file ---- */
    FILE *f = fopen(file, "rb");
    if (!f) { perror("fopen"); return 1; }
    fseek(f, 0, SEEK_END); long fsize = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *data = malloc(fsize);
    if (!data) { fprintf(stderr, "malloc failed\n"); return 1; }
    if ((long)fread(data, 1, fsize, f) != fsize) {
        fprintf(stderr, "short read\n"); return 1;
    }
    fclose(f);

    print_hardware();

#if defined(__aarch64__) || defined(__ARM_NEON)
    if (g_hw.ncpu >= 4) {
        printf(CLR_YELLOW "[!] On Android/Termux: run `termux-wake-lock` "
               "before a long run to prevent CPU sleep." CLR_RESET "\n");
    }
#if !defined(__ARM_FEATURE_CRYPTO)
    printf(CLR_YELLOW "[!] Not built with -march=armv8-a+crypto. "
           "SHA-256 and AES paths will be slower." CLR_RESET "\n");
    printf(CLR_DIM "    Rebuild: clang -O3 -march=armv8-a+crypto -pthread ..."
           CLR_RESET "\n");
#endif
#endif

    printf("\n[i] Backup: %s (%ld bytes)\n", file, fsize);

    /* ---- Detect plans ---- */
    const crypto_plan_t *candidates[MAX_PLANS];
    int ncand = detect_plans(data, (size_t)fsize, candidates, MAX_PLANS);

    if (ncand == 0) {
        printf(CLR_RED "\n[!] No plan in the registry matches this file.\n" CLR_RESET);
        printf("    Known containers:\n");
        for (int k = 0; k < g_plan_count; k++) {
            const crypto_plan_t *p = &g_plans[k];
            if (p->container_magic)
                printf("      %s  (%zu-byte header + %zu-byte salt)\n",
                       p->container_magic, p->container_header_len, p->salt_len);
        }
        printf("\n    Run --info %s for a full diagnostic.\n", file);
        free(data);
        return 1;
    }

    printf("[i] Container: %s  (%d candidate plan%s)\n",
           candidates[0]->container_magic, ncand, ncand == 1 ? "" : "s");
    for (int k = 0; k < ncand; k++)
        printf("      [%d] %s\n", k + 1, candidates[k]->id);

    /* ---- Pin a plan if requested ---- */
    const crypto_plan_t *pinned = NULL;
    if (strcmp(mode, "plan-id") == 0) {
        for (int k = 0; k < g_plan_count; k++) {
            if (strcmp(g_plans[k].id, plan_id) == 0) { pinned = &g_plans[k]; break; }
        }
        if (!pinned) {
            fprintf(stderr, "Unknown plan id: %s\n", plan_id);
            fprintf(stderr, "Run --list-plans to see registered plans.\n");
            free(data); return 1;
        }
        int ok = 0;
        for (int k = 0; k < ncand; k++)
            if (candidates[k] == pinned) ok = 1;
        if (!ok) {
            fprintf(stderr, CLR_RED "[!] Plan %s does not match this file's container.\n" CLR_RESET,
                    plan_id);
            free(data); return 1;
        }
        printf("[i] Plan pinned: %s\n", pinned->id);
    }

    /* ---- Extract container bytes ---- */
    const crypto_plan_t *base = pinned ? pinned : candidates[0];
    g_salt     = data + base->container_header_len;
    g_salt_len = base->salt_len;
    g_ct       = g_salt + base->salt_len;
    g_ctlen    = (size_t)fsize - base->container_header_len - base->salt_len;

    if ((g_ctlen % base->block_size) != 0) {
        fprintf(stderr, "Ciphertext length %zu is not a multiple of %zu\n",
                g_ctlen, base->block_size);
        free(data); return 1;
    }

    /* ---- Phase 1: built-ins × plans ---- */
    const crypto_plan_t *selected = NULL;
    int hit = 0;
    unsigned char *plain1 = NULL;
    int plen1 = 0;

    if (pinned) {
        printf("\n" CLR_BOLD "[Phase 1]" CLR_RESET " Built-ins against pinned plan %s...\n",
               pinned->id);
        int pad_ok = 0;
        for (int k = 0; g_builtin[k]; k++) {
            if (try_password_with_plan(pinned, g_ct, g_ctlen, g_salt, g_salt_len,
                                        g_builtin[k], &plain1, &plen1, &pad_ok)) {
                strncpy(g_found_pw, g_builtin[k], sizeof(g_found_pw) - 1);
                selected = pinned; hit = 1; break;
            }
        }
    } else {
        printf("\n" CLR_BOLD "[Phase 1]" CLR_RESET " Built-ins × %d plans...\n", ncand);
        selected = phase1_builtins(g_ct, g_ctlen, g_salt, g_salt_len,
                                   candidates, ncand, &hit, &plain1, &plen1);
    }

    if (hit) {
        printf(CLR_GREEN CLR_BOLD "\n[+] PASSWORD FOUND (built-in): %s" CLR_RESET "\n",
               g_found_pw);
        printf(CLR_GREEN "[+] Plan: %s" CLR_RESET "\n", selected->id);
        save_and_preview(g_found_pw, selected, plain1, plen1);
        free(plain1);
        free(data);
        return 0;
    }

    if (pinned) {
        /* With a pinned plan, keep going — no ambiguity to resolve. */
        selected = pinned;
    } else {
        /* auto and all both fall through here.  auto already tried
         * built-ins × every matching plan and missed; fall back to trying
         * the wordlist against every matching plan (same as --plans all). */
        if (strcmp(mode, "auto") == 0) {
            printf("\n" CLR_YELLOW "[!] Built-ins did not produce a structure hit under any plan." CLR_RESET "\n");
            printf("    The %s container cannot distinguish which digest or AES size\n",
                   base->container_magic);
            printf("    was used.  Falling back to trying the wordlist against all %d\n", ncand);
            printf("    matching plans.  This is %d× slower than a locked-in run.\n", ncand);
            printf("    If you know the format, use --plan-id <id> (see --list-plans).\n\n");
        }
    }

    /* ---- Wordlist phase ---- */
    if (url_count == 0) {
        printf("\nWordlist URLs (one per line, empty line to finish):\n");
        fflush(stdout);
        char buf[1024];
        int cap = 16;
        char **tmp = malloc(cap * sizeof(char *));
        while (fgets(buf, sizeof(buf), stdin)) {
            size_t l = strlen(buf);
            while (l && (buf[l-1] == '\n' || buf[l-1] == '\r')) buf[--l] = 0;
            if (l == 0) break;
            if (url_count >= cap) {
                cap *= 2;
                tmp = realloc(tmp, cap * sizeof(char *));
            }
            tmp[url_count++] = strdup(buf);
        }
        urls = tmp;
    }

    if (url_count == 0) {
        printf(CLR_RED "\n[-] No wordlists provided." CLR_RESET "\n");
        free(data); return 1;
    }

    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !tmpdir[0]) tmpdir = "/tmp";
    char **wordlists = malloc(url_count * sizeof(char *));
    int wl_count = 0;
    for (int k = 0; k < url_count; k++) {
        char tmpname[512];
        snprintf(tmpname, sizeof(tmpname), "%s/arris_wl_%d_%d.txt",
                 tmpdir, (int)getpid(), k);
        if (fetch_wordlist(urls[k], tmpname))
            wordlists[wl_count++] = strdup(tmpname);
    }
    if (wl_count == 0) {
        printf(CLR_RED "\n[-] No wordlists fetched." CLR_RESET "\n");
        free(data); return 1;
    }

    size_t total_words = 0;
    for (int w = 0; w < wl_count; w++) {
        FILE *wf = fopen(wordlists[w], "r");
        if (!wf) continue;
        char line[512];
        while (fgets(line, sizeof(line), wf)) {
            size_t l = strlen(line);
            while (l && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
            if (l > 0) total_words++;
        }
        fclose(wf);
    }

    g_wl_count = wl_count;

    /* Determine the plan list to iterate. */
    const crypto_plan_t *run_plans[MAX_PLANS];
    int run_n = 0;
    if (pinned) {
        run_plans[run_n++] = pinned;
        g_total_words = total_words;
    } else {
        /* auto (fallback) and all both iterate every matching plan. */
        for (int k = 0; k < ncand; k++) run_plans[run_n++] = candidates[k];
        g_total_words = total_words * (size_t)run_n;
    }
    g_plan_count = run_n;

    /* Resume state. */
    char resume_plan_id[64] = {0};
    int skip_until_wl = -1;
    int resume_active = 0;
    if (use_resume) {
        if (load_resume_state(resume_plan_id, sizeof(resume_plan_id),
                              &skip_until_wl)) {
            printf("[i] Resume state: skip past plan %s wordlist %d\n",
                   resume_plan_id, skip_until_wl);
            resume_active = 1;
        } else {
            printf("[i] --resume: no .arris_brute.resume file, starting fresh\n");
        }
    }

    printf(CLR_BOLD "\n[Phase 3]" CLR_RESET " Brute-forcing %zu candidates with %d threads across %d plan%s\n",
           total_words, g_hw.threads, run_n, run_n == 1 ? "" : "s");
    printf(CLR_DIM "[i] Progress refreshes every 500 ms\n\n" CLR_RESET);

    double t_start = (double)time(NULL);

    pthread_t prog_tid;
    pthread_create(&prog_tid, NULL, progress_thread, NULL);

    int seen_resume = !resume_active;
    for (int p = 0; p < run_n && !atomic_load(&g_found); p++) {
        atomic_store(&g_plan_index, p + 1);
        printf(CLR_BOLD "[i] Now trying plan: %s" CLR_RESET "\n", run_plans[p]->id);

        int start_wl = 0;
        if (!seen_resume) {
            if (strcmp(run_plans[p]->id, resume_plan_id) != 0) {
                printf(CLR_DIM "[i] skipping %s (before resume point)" CLR_RESET "\n",
                       run_plans[p]->id);
                continue;
            }
            seen_resume = 1;
            start_wl = skip_until_wl + 1;
            printf(CLR_DIM "[i] resuming at wordlist %d" CLR_RESET "\n", start_wl);
        }

        run_plan_on_wordlists(run_plans[p], wordlists, wl_count, &t_start, start_wl);
    }

    atomic_store(&g_done, 1);
    pthread_join(prog_tid, NULL);
    fprintf(stderr, "\n");

    double elapsed = (double)time(NULL) - t_start;

    int success = 0;
    const crypto_plan_t *winning = NULL;
    if (atomic_load(&g_found)) {
        printf("\n" CLR_GREEN CLR_BOLD "[+] SUCCESS! Password: %s" CLR_RESET "\n", g_found_pw);
        unsigned char *plain = NULL;
        int plen = 0, pad_ok = 0;

        /* Try every matching plan to find the one that decrypts to a
         * structured plaintext — that's our winner. */
        for (int k = 0; k < ncand && !success; k++) {
            if (try_password_with_plan(candidates[k], g_ct, g_ctlen, g_salt, g_salt_len,
                                        g_found_pw, &plain, &plen, &pad_ok)) {
                winning = candidates[k];
                printf(CLR_GREEN "[+] Plan: %s" CLR_RESET "\n", winning->id);
                save_and_preview(g_found_pw, winning, plain, plen);
                free(plain);
                success = 1;
            }
        }
    }

    if (!success)
        printf("\n" CLR_RED "[-] Password not found." CLR_RESET "\n");

    printf("[i] Elapsed: %.1f s | Tested: %lu | Avg: %.0f/s | FPs: %lu\n",
           elapsed, atomic_load(&g_tested),
           elapsed > 0 ? atomic_load(&g_tested) / elapsed : 0,
           atomic_load(&g_fp_count));

    /* Cleanup temp wordlists */
    for (int w = 0; w < wl_count; w++) {
        unlink(wordlists[w]);
        free(wordlists[w]);
    }
    free(wordlists);

    free(data);
    return success ? 0 : 1;
}

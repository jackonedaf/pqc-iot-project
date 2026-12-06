/*
 * ESP32 native KEM benchmark: X25519, ML-KEM-512/768/1024 and HQC-128/192/256
 * (PQClean "clean").
 *
 * 1. Stack probe: every operation of every algorithm runs once in a fresh FreeRTOS task with a
 *    large stack; the task's stack high-water mark gives the peak stack the operation needs.
 *    PQClean allocates no dynamic heap; stack and static RAM are measured separately.
 * 2. Timing: warm-up, then N iterations of keygen/encaps/decaps with a shared-secret check.
 *
 * Samples are streamed as CSV lines; memory probes follow and the run ends with "DONE".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/ecdh.h"
#include "sdkconfig.h"

#include "crypto_kem/hqc-128/clean/api.h"
#include "crypto_kem/hqc-192/clean/api.h"
#include "crypto_kem/hqc-256/clean/api.h"
#include "crypto_kem/ml-kem-512/clean/api.h"
#include "crypto_kem/ml-kem-768/clean/api.h"
#include "crypto_kem/ml-kem-1024/clean/api.h"
#include "hqc_static_scratch.h"
#include "monocypher.h"

enum {
    ALG_X25519, ALG_X25519_MONO, ALG_MLKEM512, ALG_MLKEM768, ALG_MLKEM1024,
    ALG_HQC128, ALG_HQC192, ALG_HQC256, ALG_COUNT
};
enum { OP_KEYGEN, OP_ENCAPS, OP_DECAPS, OP_COUNT };

static const char *ALG_NAMES[ALG_COUNT] = {
    "x25519-mbedtls", "x25519-monocypher", "ml-kem-512", "ml-kem-768",
    "ml-kem-1024", "hqc-128", "hqc-192", "hqc-256"
};
static const char *OP_NAMES[OP_COUNT] = {"keygen", "encaps", "decaps"};
/* Level-dependent counts target a 30-60 minute four-run crossover series. */
static const int ITERATIONS[ALG_COUNT] = {20, 20, 100, 100, 100, 100, 60, 20};
static uint8_t g_eph_sk[32];
#define WARMUP 2

/* Buffers sized for HQC-256, kept off the task stacks. */
static uint8_t g_pk[8000], g_sk[8000], g_ct[16000], g_ss_enc[64], g_ss_dec[64];

static mbedtls_ecp_group g_grp;
static mbedtls_mpi g_d, g_e, g_z_enc, g_z_dec;
static mbedtls_ecp_point g_Q, g_E;

static int esp_rng(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static void sizes(int alg, size_t *pk, size_t *sk, size_t *ct, size_t *ss) {
    switch (alg) {
    case ALG_MLKEM512:
        *pk = PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES;
        break;
    case ALG_MLKEM768:
        *pk = PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES;
        break;
    case ALG_MLKEM1024:
        *pk = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_MLKEM1024_CLEAN_CRYPTO_BYTES;
        break;
    case ALG_HQC128:
        *pk = PQCLEAN_HQC128_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_HQC128_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES;
        break;
    case ALG_HQC192:
        *pk = PQCLEAN_HQC192_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_HQC192_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_HQC192_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_HQC192_CLEAN_CRYPTO_BYTES;
        break;
    case ALG_HQC256:
        *pk = PQCLEAN_HQC256_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_HQC256_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_HQC256_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_HQC256_CLEAN_CRYPTO_BYTES;
        break;
    default:
        *pk = *sk = *ct = *ss = 32;
    }
}

/* Runs one operation on the shared global state. Returns 0 on success. */
static int run_op(int alg, int op) {
    switch (alg) {
    case ALG_MLKEM512:
        if (op == OP_KEYGEN) return PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_MLKEM768:
        if (op == OP_KEYGEN) return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_MLKEM1024:
        if (op == OP_KEYGEN) return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_HQC128:
        if (op == OP_KEYGEN) return PQCLEAN_HQC128_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_HQC128_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_HQC128_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_HQC192:
        if (op == OP_KEYGEN) return PQCLEAN_HQC192_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_HQC192_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_HQC192_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_HQC256:
        if (op == OP_KEYGEN) return PQCLEAN_HQC256_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_HQC256_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_HQC256_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_X25519_MONO:
        /* RFC 7748 X25519 from Monocypher; clamping happens inside crypto_x25519. */
        if (op == OP_KEYGEN) {
            esp_fill_random(g_sk, 32);
            crypto_x25519_public_key(g_pk, g_sk);
        } else if (op == OP_ENCAPS) {
            esp_fill_random(g_eph_sk, 32);
            crypto_x25519_public_key(g_ct, g_eph_sk);
            crypto_x25519(g_ss_enc, g_eph_sk, g_pk);
        } else {
            crypto_x25519(g_ss_dec, g_sk, g_ct);
        }
        return 0;
    default:
        /* X25519 used as a KEM: encaps = ephemeral key + DH with the static public key. */
        if (op == OP_KEYGEN) return mbedtls_ecdh_gen_public(&g_grp, &g_d, &g_Q, esp_rng, NULL);
        if (op == OP_ENCAPS) {
            int rc = mbedtls_ecdh_gen_public(&g_grp, &g_e, &g_E, esp_rng, NULL);
            return rc ? rc : mbedtls_ecdh_compute_shared(&g_grp, &g_z_enc, &g_Q, &g_e, esp_rng, NULL);
        }
        return mbedtls_ecdh_compute_shared(&g_grp, &g_z_dec, &g_E, &g_d, esp_rng, NULL);
    }
}

static int secrets_match(int alg) {
    if (alg == ALG_X25519) return mbedtls_mpi_cmp_mpi(&g_z_enc, &g_z_dec) == 0;
    size_t pk, sk, ct, ss;
    sizes(alg, &pk, &sk, &ct, &ss);
    return memcmp(g_ss_enc, g_ss_dec, ss) == 0;
}

static const char *algorithm_skip_reason(int alg, uint32_t stack) {
    if (alg == ALG_HQC192 || alg == ALG_HQC256) {
        if (!pqclean_hqc_static_scratch_enabled()) return "requires-hqc-static-scratch";
        /* HQC-256 encaps overflowed a 100 KiB task stack on ESP32-A. */
        uint32_t minimum = alg == ALG_HQC256 ? 112 * 1024 : 96 * 1024;
        if (stack < minimum) return "insufficient-task-stack";
    } else if (alg == ALG_HQC128) {
        uint32_t minimum = pqclean_hqc_static_scratch_enabled() ? 40 * 1024 : 64 * 1024;
        if (stack < minimum) return "insufficient-task-stack";
    } else if (stack < 32 * 1024) {
        return "insufficient-task-stack";
    }
    return NULL;
}

/* ---------------------------------------------------------------- stack probe */

typedef struct {
    int alg, op, rc;
    uint32_t free_stack;
    SemaphoreHandle_t done;
} probe_t;

static void probe_task(void *arg) {
    probe_t *p = arg;
    p->rc = p->alg < 0 ? 0 : run_op(p->alg, p->op);
    p->free_stack = uxTaskGetStackHighWaterMark(NULL); /* bytes on ESP-IDF */
    xSemaphoreGive(p->done);
    vTaskDelete(NULL);
}

static uint32_t probe(int alg, int op, uint32_t stack, int *rc) {
    probe_t p = {.alg = alg, .op = op, .done = xSemaphoreCreateBinary()};
    if (xTaskCreatePinnedToCore(probe_task, "probe", stack, &p, 5, NULL, 1) != pdPASS) {
        printf("ERROR,probe task allocation failed,%lu\n", (unsigned long)stack);
        abort();
    }
    xSemaphoreTake(p.done, portMAX_DELAY);
    vSemaphoreDelete(p.done);
    vTaskDelay(pdMS_TO_TICKS(20)); /* let the idle task free the deleted task's stack */
    *rc = p.rc;
    return stack - p.free_stack;
}

/* ---------------------------------------------------------------- timing */

typedef struct {
    SemaphoreHandle_t done;
    uint32_t stack;
} bench_t;

static void bench_task(void *arg) {
    bench_t *b = arg;
    int max_iterations = 0;
    for (int alg = 0; alg < ALG_COUNT; alg++) {
        if (!algorithm_skip_reason(alg, b->stack) && ITERATIONS[alg] > max_iterations)
            max_iterations = ITERATIONS[alg];
    }

    for (int i = -WARMUP; i < max_iterations; i++) {
        for (int offset = 0; offset < ALG_COUNT; offset++) {
            int alg = (i + WARMUP + offset) % ALG_COUNT;
            if (algorithm_skip_reason(alg, b->stack)) continue;
            if (i >= ITERATIONS[alg]) continue;
            int rc[OP_COUNT];
            int64_t elapsed[OP_COUNT];
            for (int op = 0; op < OP_COUNT; op++) {
                int64_t start = esp_timer_get_time();
                rc[op] = run_op(alg, op);
                elapsed[op] = esp_timer_get_time() - start;
            }
            int matched = secrets_match(alg);
            if (i >= 0) {
                for (int op = 0; op < OP_COUNT; op++)
                    printf("SAMPLE,%s,%s,%d,%lld,%d,%d\n", ALG_NAMES[alg], OP_NAMES[op],
                           i, (long long)elapsed[op], rc[op], matched);
            }
            vTaskDelay(1);
        }
    }

    xSemaphoreGive(b->done);
    vTaskDelete(NULL);
}

/* ---------------------------------------------------------------- main */

void app_main(void) {
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    printf("\nBEGIN\n");
    printf("INFO,idf,%s\n", esp_get_idf_version());
    printf("INFO,benchmark_version,2\n");
    printf("INFO,chip_model,%d\nINFO,chip_revision,%d\nINFO,cores,%d\n", chip.model,
           chip.revision, chip.cores);
    printf("INFO,cpu_mhz,%d\n", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    printf("INFO,free_heap,%u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));
    mbedtls_ecp_group_init(&g_grp);
    mbedtls_mpi_init(&g_d);
    mbedtls_mpi_init(&g_e);
    mbedtls_mpi_init(&g_z_enc);
    mbedtls_mpi_init(&g_z_dec);
    mbedtls_ecp_point_init(&g_Q);
    mbedtls_ecp_point_init(&g_E);
    if (mbedtls_ecp_group_load(&g_grp, MBEDTLS_ECP_DP_CURVE25519) != 0) {
        printf("ERROR,curve25519 unavailable\n");
        abort();
    }
    size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    printf("INFO,largest_free_block,%u\n", (unsigned)largest);

    for (int alg = 0; alg < ALG_COUNT; alg++) {
        size_t pk, sk, ct, ss;
        sizes(alg, &pk, &sk, &ct, &ss);
        printf("SIZE,%s,%u,%u,%u,%u\n", ALG_NAMES[alg], (unsigned)pk, (unsigned)sk,
               (unsigned)ct, (unsigned)ss);
    }

    /* HQC-192/256 still need substantial task stack with static Karatsuba scratch. */
    if (largest <= 16 * 1024) {
        printf("ERROR,largest free block too small,%u\n", (unsigned)largest);
        abort();
    }
    uint32_t reserve = pqclean_hqc_static_scratch_enabled() ? 8 * 1024 : 16 * 1024;
    uint32_t stack_limit = pqclean_hqc_static_scratch_enabled() ? 112 * 1024 : 96 * 1024;
    uint32_t stack = (uint32_t)((largest > stack_limit + reserve ? stack_limit : largest - reserve) &
                                ~1023u);
    printf("INFO,probe_stack,%lu\n", (unsigned long)stack);
    if (stack < 32 * 1024) {
        printf("ERROR,task stack too small,%lu\n", (unsigned long)stack);
        abort();
    }

    for (int alg = 0; alg < ALG_COUNT; alg++) {
        const char *reason = algorithm_skip_reason(alg, stack);
        if (reason) printf("SKIP,%s,%s\n", ALG_NAMES[alg], reason);
    }

    bench_t b = {.done = xSemaphoreCreateBinary(), .stack = stack};
    if (b.done == NULL ||
        xTaskCreatePinnedToCore(bench_task, "bench", stack, &b, 5, NULL, 1) != pdPASS) {
        printf("ERROR,benchmark task allocation failed,%lu\n", (unsigned long)stack);
        abort();
    }
    xSemaphoreTake(b.done, portMAX_DELAY);
    vSemaphoreDelete(b.done);
    vTaskDelay(pdMS_TO_TICKS(20));
    printf("INFO,timing_complete,1\n");

    int rc;
    uint32_t baseline = probe(-1, 0, stack, &rc);
    printf("STACK,baseline,none,%lu,%lu,0\n", (unsigned long)baseline, (unsigned long)stack);
    for (int alg = 0; alg < ALG_COUNT; alg++) {
        if (algorithm_skip_reason(alg, stack)) continue;
        for (int op = 0; op < OP_COUNT; op++) {
            uint32_t used = probe(alg, op, stack, &rc);
            printf("STACK,%s,%s,%lu,%lu,%d\n", ALG_NAMES[alg], OP_NAMES[op], (unsigned long)used,
                   (unsigned long)stack, rc);
        }
        printf("CHECK,%s,%s\n", ALG_NAMES[alg], secrets_match(alg) ? "ok" : "MISMATCH");
    }

    printf("INFO,min_free_heap_ever,%u\n", (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
    printf("DONE\n");
}

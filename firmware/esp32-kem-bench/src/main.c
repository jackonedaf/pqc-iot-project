/*
 * ESP32 native KEM benchmark: X25519 (mbedTLS and Monocypher), ML-KEM-768 and HQC-128
 * (PQClean "clean").
 *
 * 1. Stack probe: every operation of every algorithm runs once in a fresh FreeRTOS task with a
 *    large stack; the task's stack high-water mark gives the peak stack the operation needs.
 *    PQClean allocates nothing on the heap, so stack is the memory that limits the device.
 * 2. Timing: warm-up, then N iterations of keygen/encaps/decaps with a shared-secret check.
 *
 * Results are printed as CSV lines (INFO, SIZE, STACK, TIME) and finish with "DONE".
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
#include "crypto_kem/ml-kem-768/clean/api.h"
#include "monocypher.h"

enum { ALG_X25519, ALG_X25519_MONO, ALG_MLKEM768, ALG_HQC128, ALG_COUNT };
enum { OP_KEYGEN, OP_ENCAPS, OP_DECAPS, OP_COUNT };

static const char *ALG_NAMES[ALG_COUNT] = {"x25519-mbedtls", "x25519-monocypher", "ml-kem-768",
                                           "hqc-128"};
static const char *OP_NAMES[OP_COUNT] = {"keygen", "encaps", "decaps"};
static const int ITERATIONS[ALG_COUNT] = {50, 100, 100, 20};
static uint8_t g_eph_sk[32];
#define WARMUP 2
#define MAX_ITERATIONS 100

/* Buffers sized for the largest scheme (HQC-128 / ML-KEM-768), kept off the task stacks. */
static uint8_t g_pk[2400], g_sk[2400], g_ct[4433], g_ss_enc[64], g_ss_dec[64];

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
    case ALG_MLKEM768:
        *pk = PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES;
        break;
    case ALG_HQC128:
        *pk = PQCLEAN_HQC128_CLEAN_CRYPTO_PUBLICKEYBYTES;
        *sk = PQCLEAN_HQC128_CLEAN_CRYPTO_SECRETKEYBYTES;
        *ct = PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss = PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES;
        break;
    default:
        *pk = *sk = *ct = *ss = 32;
    }
}

/* Runs one operation on the shared global state. Returns 0 on success. */
static int run_op(int alg, int op) {
    switch (alg) {
    case ALG_MLKEM768:
        if (op == OP_KEYGEN) return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
    case ALG_HQC128:
        if (op == OP_KEYGEN) return PQCLEAN_HQC128_CLEAN_crypto_kem_keypair(g_pk, g_sk);
        if (op == OP_ENCAPS) return PQCLEAN_HQC128_CLEAN_crypto_kem_enc(g_ct, g_ss_enc, g_pk);
        return PQCLEAN_HQC128_CLEAN_crypto_kem_dec(g_ss_dec, g_ct, g_sk);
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

static int64_t g_times[OP_COUNT][MAX_ITERATIONS];

static int cmp_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

typedef struct {
    SemaphoreHandle_t done;
} bench_t;

static void bench_task(void *arg) {
    bench_t *b = arg;
    for (int alg = 0; alg < ALG_COUNT; alg++) {
        int n = ITERATIONS[alg], failures = 0;
        for (int i = -WARMUP; i < n; i++) {
            int64_t t[OP_COUNT + 1];
            t[0] = esp_timer_get_time();
            for (int op = 0; op < OP_COUNT; op++) {
                if (run_op(alg, op) != 0) failures++;
                t[op + 1] = esp_timer_get_time();
            }
            if (!secrets_match(alg)) failures++;
            if (i >= 0)
                for (int op = 0; op < OP_COUNT; op++) g_times[op][i] = t[op + 1] - t[op];
            vTaskDelay(1);
        }
        for (int op = 0; op < OP_COUNT; op++) {
            int64_t sum = 0;
            for (int i = 0; i < n; i++) sum += g_times[op][i];
            qsort(g_times[op], n, sizeof(int64_t), cmp_i64);
            int64_t median = n % 2 ? g_times[op][n / 2]
                                   : (g_times[op][n / 2 - 1] + g_times[op][n / 2]) / 2;
            printf("TIME,%s,%s,%d,%lld,%lld,%lld,%lld,%d\n", ALG_NAMES[alg], OP_NAMES[op], n,
                   median, sum / n, g_times[op][0], g_times[op][n - 1], failures);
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
    printf("INFO,chip_model,%d\nINFO,chip_revision,%d\nINFO,cores,%d\n", chip.model,
           chip.revision, chip.cores);
    printf("INFO,cpu_mhz,%d\n", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    printf("INFO,free_heap,%u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));
    size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    printf("INFO,largest_free_block,%u\n", (unsigned)largest);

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

    for (int alg = 0; alg < ALG_COUNT; alg++) {
        size_t pk, sk, ct, ss;
        sizes(alg, &pk, &sk, &ct, &ss);
        printf("SIZE,%s,%u,%u,%u,%u\n", ALG_NAMES[alg], (unsigned)pk, (unsigned)sk,
               (unsigned)ct, (unsigned)ss);
    }

    /* One large stack for probes and the timing task, leaving headroom for the system. */
    uint32_t stack = (uint32_t)((largest > 112 * 1024 ? 96 * 1024 : largest - 16 * 1024) & ~1023u);
    printf("INFO,probe_stack,%lu\n", (unsigned long)stack);
    int rc;
    uint32_t baseline = probe(-1, 0, stack, &rc);
    printf("STACK,baseline,none,%lu,%lu,0\n", (unsigned long)baseline, (unsigned long)stack);
    for (int alg = 0; alg < ALG_COUNT; alg++) {
        for (int op = 0; op < OP_COUNT; op++) {
            uint32_t used = probe(alg, op, stack, &rc);
            printf("STACK,%s,%s,%lu,%lu,%d\n", ALG_NAMES[alg], OP_NAMES[op], (unsigned long)used,
                   (unsigned long)stack, rc);
        }
        printf("CHECK,%s,%s\n", ALG_NAMES[alg], secrets_match(alg) ? "ok" : "MISMATCH");
    }

    bench_t b = {.done = xSemaphoreCreateBinary()};
    xTaskCreatePinnedToCore(bench_task, "bench", stack, &b, 5, NULL, 1);
    xSemaphoreTake(b.done, portMAX_DELAY);

    printf("INFO,min_free_heap_ever,%u\n", (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
    printf("DONE\n");
}

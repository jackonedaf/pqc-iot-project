/*
 * ESP32 sensor for the MQTT + PQC laboratory. Speaks the same protocol as pqc_iot/device.py so the
 * unchanged Python gateway accepts it:
 *   hello -> offer -> exchange (each HMAC-SHA256 with the device PSK) -> ready
 *   HKDF-SHA256(secret, salt = SHA-256(canonical {"exchange","offer"})) -> up/down AES-256-GCM keys
 *   data #n (AES-GCM, nonce = 0^4 || n, AAD = canonical header) -> ack #n
 *
 * JSON is canonical (sorted keys, no spaces). Messages we sign carry integer timestamps so the
 * gateway's re-serialisation is byte-identical; messages we receive are verified on their raw
 * bytes with the "mac"/"ciphertext" member cut out.
 *
 * Experiment (algorithm order rotated every round so Wi-Fi disturbances hit all KEMs alike):
 *   1. HS_ROUNDS rounds of one fresh handshake per KEM;
 *   2. for each padding size and KEM: one handshake, then RTT_COUNT telemetry round trips.
 * Output: CSV-like lines (INFO, NET, MEM, HS, HSFAIL, RTT, RTTFAIL) ending with DONE.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "driver/uart.h"
#include "esp_wifi.h"
#include "lwip/sockets.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "mbedtls/base64.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "mqtt_client.h"
#include "nvs_flash.h"

#include "crypto_kem/hqc-128/clean/api.h"
#include "crypto_kem/ml-kem-768/clean/api.h"
#include "monocypher.h"
#include "secrets.h"

#define DEVICE "sensor-01"
#define TOPIC_UP "pqc/v1/" DEVICE "/up"
#define TOPIC_DOWN "pqc/v1/" DEVICE "/down"
#define MSG_MAX 8192
#ifndef PROTO_STACK
#define PROTO_STACK (64 * 1024) /* client only encapsulates: HQC-128 peak ~53 KB */
#endif
#define TIMEOUT_MS 10000
#define HS_ROUNDS 30
#define RTT_COUNT 40
#define RTT_INTERVAL_MS 200
#define HELLO_GAP_MS 1200 /* gateway accepts at most one hello per second */
#define SESSION_RENEW_US (180LL * 1000000)
#define PADDING_MAX 4096

static const char *ALGORITHMS[] = {"x25519", "ml-kem-768", "hqc-128"};
static const int PADDINGS[] = {0, 1024, 4096};

/* ---------------------------------------------------------------- global state */

static EventGroupHandle_t g_events;
#define EV_WIFI BIT0
#define EV_MQTT BIT1
static QueueHandle_t g_inbox;
static esp_mqtt_client_handle_t g_mqtt;

typedef struct {
    char *data;
    size_t len;
} message_t;

typedef struct {
    const char *alg;
    char sid[65];
    uint8_t up[32], down[32];
    int64_t created_us;
    int sequence;
} session_t;

static session_t g_session;

/* Large buffers live in .bss so the task stack is left to the KEM implementations. */
static char g_offer[MSG_MAX], g_exchange[MSG_MAX], g_out[MSG_MAX], g_work[MSG_MAX];
static char g_b64[6144];
static char g_payload[PADDING_MAX + 160];
static uint8_t g_pk[2400], g_ct[4433], g_ss[64], g_buf[4600];

/* ---------------------------------------------------------------- small helpers */

static void hexify(const uint8_t *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = 0;
}

static int ct_equal(const char *a, const char *b, size_t n) {
    unsigned char diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static int b64_encode(const uint8_t *in, size_t n, char *out, size_t cap) {
    size_t olen = 0;
    if (mbedtls_base64_encode((unsigned char *)out, cap, &olen, in, n)) return -1;
    out[olen] = 0;
    return (int)olen;
}

static int b64_decode(const char *in, size_t n, uint8_t *out, size_t cap) {
    size_t olen = 0;
    if (mbedtls_base64_decode(out, cap, &olen, (const unsigned char *)in, n)) return -1;
    return (int)olen;
}

/* Value of a string member "key":"value" (our peers never escape characters in these values). */
static int json_str(const char *json, const char *key, char *out, size_t cap) {
    char pattern[32];
    snprintf(pattern, sizeof pattern, "\"%s\":\"", key);
    const char *start = strstr(json, pattern);
    if (!start) return -1;
    start += strlen(pattern);
    const char *end = strchr(start, '"');
    if (!end || (size_t)(end - start) >= cap) return -1;
    memcpy(out, start, end - start);
    out[end - start] = 0;
    return (int)(end - start);
}

static int json_int(const char *json, const char *key, long long *value) {
    char pattern[32];
    snprintf(pattern, sizeof pattern, "\"%s\":", key);
    const char *start = strstr(json, pattern);
    if (!start) return -1;
    char *end;
    *value = strtoll(start + strlen(pattern), &end, 10);
    return end == start + strlen(pattern) ? -1 : 0;
}

/* Copy json without the string member "key":"...", keeping it canonical. */
static int json_without(const char *json, const char *key, char *out, size_t cap) {
    char pattern[32];
    snprintf(pattern, sizeof pattern, "\"%s\":\"", key);
    const char *start = strstr(json, pattern);
    if (!start) return -1;
    const char *end = strchr(start + strlen(pattern), '"');
    if (!end) return -1;
    end++;
    if (*end == ',') end++;            /* member followed by another one */
    else if (start[-1] == ',') start--; /* last member: drop the preceding comma */
    size_t head = start - json, tail = strlen(end);
    if (head + tail + 1 > cap) return -1;
    memcpy(out, json, head);
    memcpy(out + head, end, tail + 1);
    return (int)(head + tail);
}

typedef struct {
    const char *key;
    const char *value; /* JSON fragment: already quoted string or number */
} member_t;

static int member_cmp(const void *a, const void *b) {
    return strcmp(((const member_t *)a)->key, ((const member_t *)b)->key);
}

/* Canonical JSON object, like json.dumps(sort_keys=True, separators=(",", ":")). */
static int canonical(member_t *m, int n, char *out, size_t cap) {
    qsort(m, n, sizeof *m, member_cmp);
    size_t len = 0;
    out[len++] = '{';
    for (int i = 0; i < n; i++) {
        int w = snprintf(out + len, cap - len, "%s\"%s\":%s", i ? "," : "", m[i].key, m[i].value);
        if (w < 0 || (size_t)w >= cap - len) return -1;
        len += w;
    }
    if (len + 2 > cap) return -1;
    out[len++] = '}';
    out[len] = 0;
    return (int)len;
}

static void hmac_hex(const char *data, size_t n, char out[65]) {
    uint8_t mac[32];
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), DEVICE_PSK, sizeof DEVICE_PSK,
                    (const unsigned char *)data, n, mac);
    hexify(mac, 32, out);
}

/* Signed message: members + "mac" over the canonical body without "mac". */
static int signed_message(member_t *m, int n, char *out, size_t cap) {
    if (canonical(m, n, g_work, sizeof g_work) < 0) return -1;
    char mac[65], quoted[68];
    hmac_hex(g_work, strlen(g_work), mac);
    snprintf(quoted, sizeof quoted, "\"%s\"", mac);
    m[n].key = "mac";
    m[n].value = quoted;
    return canonical(m, n + 1, out, cap);
}

static int verify_signed(const char *raw) {
    char mac[65], expected[65];
    if (json_str(raw, "mac", mac, sizeof mac) != 64) return -1;
    int n = json_without(raw, "mac", g_work, sizeof g_work);
    if (n < 0) return -1;
    hmac_hex(g_work, n, expected);
    return ct_equal(mac, expected, 64) ? 0 : -1;
}

static void gcm_nonce(int sequence, uint8_t nonce[12]) {
    memset(nonce, 0, 12);
    for (int i = 0; i < 8; i++) nonce[11 - i] = (uint8_t)((uint64_t)sequence >> (8 * i));
}

/* ---------------------------------------------------------------- MQTT and Wi-Fi */

/* esp-mqtt does not expose its socket; find the TCP connection to the broker and disable Nagle,
 * otherwise a small publish can wait for the delayed ACK of the previous segment. */
static void disable_nagle(void) {
    for (int fd = 0; fd < 64; fd++) {
        struct sockaddr_in peer;
        socklen_t len = sizeof peer;
        if (getpeername(fd, (struct sockaddr *)&peer, &len) == 0 && peer.sin_family == AF_INET &&
            ntohs(peer.sin_port) == 8883) {
            int one = 1;
            int rc = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
            printf("NET,tcp_nodelay,%d,%s\n", fd, rc == 0 ? "ok" : "failed");
        }
    }
}

static void mqtt_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    esp_mqtt_event_handle_t event = data;
    static char *assembling;
    switch ((esp_mqtt_event_id_t)id) {
    case MQTT_EVENT_CONNECTED:
        disable_nagle();
        esp_mqtt_client_subscribe(event->client, TOPIC_DOWN, 1);
        break;
    case MQTT_EVENT_SUBSCRIBED:
        xEventGroupSetBits(g_events, EV_MQTT);
        break;
    case MQTT_EVENT_DISCONNECTED:
        xEventGroupClearBits(g_events, EV_MQTT);
        printf("NET,mqtt_disconnected\n");
        break;
    case MQTT_EVENT_DATA:
        if (event->total_data_len >= MSG_MAX || event->retain) break;
        if (event->current_data_offset == 0) {
            free(assembling);
            assembling = malloc(event->total_data_len + 1);
        }
        if (!assembling) break;
        memcpy(assembling + event->current_data_offset, event->data, event->data_len);
        if (event->current_data_offset + event->data_len == event->total_data_len) {
            assembling[event->total_data_len] = 0;
            message_t msg = {assembling, event->total_data_len};
            if (xQueueSend(g_inbox, &msg, 0) != pdTRUE) free(assembling);
            assembling = NULL;
        }
        break;
    case MQTT_EVENT_ERROR:
        printf("NET,mqtt_error\n");
        break;
    default:
        break;
    }
}

static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) esp_wifi_connect();
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        xEventGroupClearBits(g_events, EV_WIFI);
        esp_wifi_connect();
    }
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) xEventGroupSetBits(g_events, EV_WIFI);
}

static void connect_network(void) {
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL);
    wifi_config_t config = {0};
    strncpy((char *)config.sta.ssid, WIFI_SSID, sizeof config.sta.ssid);
    strncpy((char *)config.sta.password, WIFI_PASSWORD, sizeof config.sta.password);
    config.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &config));
    ESP_ERROR_CHECK(esp_wifi_start());
    xEventGroupWaitBits(g_events, EV_WIFI, false, true, portMAX_DELAY);
    /* Modem sleep would add up to a beacon interval to every round trip. */
    esp_wifi_set_ps(WIFI_PS_NONE);
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK)
        printf("NET,wifi,%d,%d\n", ap.rssi, ap.primary);

    esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
    esp_netif_sntp_init(&sntp);
    if (esp_netif_sntp_sync_wait(pdMS_TO_TICKS(20000)) != ESP_OK) {
        printf("ERROR,sntp time sync failed\n");
        abort();
    }
    printf("NET,time,%lld\n", (long long)time(NULL));

    char client_id[24];
    snprintf(client_id, sizeof client_id, "pqc-esp32-%08" PRIx32, esp_random());
    esp_mqtt_client_config_t mqtt = {
        .broker.address.uri = MQTT_URI,
        .broker.verification.certificate = CA_PEM,
        .broker.verification.common_name = "mosquitto", /* certificate name, address differs */
        .credentials.username = MQTT_USERNAME,
        .credentials.client_id = client_id,
        .credentials.authentication.password = MQTT_PASSWORD,
        .session.keepalive = 30,
        .buffer.size = MSG_MAX,
        .buffer.out_size = MSG_MAX,
    };
    g_mqtt = esp_mqtt_client_init(&mqtt);
    esp_mqtt_client_register_event(g_mqtt, ESP_EVENT_ANY_ID, mqtt_event, NULL);
    esp_mqtt_client_start(g_mqtt);
    if (!(xEventGroupWaitBits(g_events, EV_MQTT, false, true, pdMS_TO_TICKS(30000)) & EV_MQTT)) {
        printf("ERROR,mqtt connect timeout\n");
        abort();
    }
    printf("NET,mqtt_ready\n");
}

static void drain_inbox(void) {
    message_t msg;
    while (xQueueReceive(g_inbox, &msg, 0) == pdTRUE) free(msg.data);
}

/* Wait for a message of the given kind; the caller frees *out. */
static int wait_kind(const char *kind, message_t *out, int64_t deadline_us) {
    while (esp_timer_get_time() < deadline_us) {
        TickType_t wait = pdMS_TO_TICKS((deadline_us - esp_timer_get_time()) / 1000 + 1);
        if (xQueueReceive(g_inbox, out, wait) != pdTRUE) return -1;
        char got[16];
        if (json_str(out->data, "kind", got, sizeof got) > 0 && strcmp(got, kind) == 0) return 0;
        free(out->data);
    }
    return -1;
}

static void memory(const char *phase) {
    printf("MEM,%s,%u,%u,%u,%u\n", phase, (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT),
           (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT),
           (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
           (unsigned)(PROTO_STACK - uxTaskGetStackHighWaterMark(NULL)));
}

/* ---------------------------------------------------------------- KEM */

static int encapsulate(const char *alg, size_t pk_len, size_t *ct_len, size_t *ss_len) {
    if (!strcmp(alg, "ml-kem-768")) {
        if (pk_len != PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES) return -1;
        *ct_len = PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss_len = PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES;
        return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(g_ct, g_ss, g_pk);
    }
    if (!strcmp(alg, "hqc-128")) {
        if (pk_len != PQCLEAN_HQC128_CLEAN_CRYPTO_PUBLICKEYBYTES) return -1;
        *ct_len = PQCLEAN_HQC128_CLEAN_CRYPTO_CIPHERTEXTBYTES;
        *ss_len = PQCLEAN_HQC128_CLEAN_CRYPTO_BYTES;
        return PQCLEAN_HQC128_CLEAN_crypto_kem_enc(g_ct, g_ss, g_pk);
    }
    /* X25519 as a KEM (RFC 7748, Monocypher): ciphertext = ephemeral public key,
     * secret = X25519(ephemeral, gateway key). ~5.7x faster than mbedTLS on the ESP32. */
    if (pk_len != 32) return -1;
    uint8_t ephemeral[32];
    esp_fill_random(ephemeral, sizeof ephemeral);
    crypto_x25519_public_key(g_ct, ephemeral);
    crypto_x25519(g_ss, ephemeral, g_pk);
    crypto_wipe(ephemeral, sizeof ephemeral);
    *ct_len = 32;
    *ss_len = 32;
    return 0;
}

/* ---------------------------------------------------------------- protocol */

/* Decrypt a gateway record (direction "down") of the given kind and sequence. */
static int open_down(const char *raw, const char *kind, int sequence, char *plain, size_t cap) {
    char value[80];
    long long v, seq;
    if (json_int(raw, "v", &v) || v != 1 || json_int(raw, "seq", &seq) || seq != sequence)
        return -1;
    if (json_str(raw, "kind", value, sizeof value) < 0 || strcmp(value, kind)) return -1;
    if (json_str(raw, "direction", value, sizeof value) < 0 || strcmp(value, "down")) return -1;
    if (json_str(raw, "sid", value, sizeof value) < 0 || strcmp(value, g_session.sid)) return -1;
    if (json_str(raw, "algorithm", value, sizeof value) < 0 || strcmp(value, g_session.alg))
        return -1;
    int b64_len = json_str(raw, "ciphertext", g_b64, sizeof g_b64);
    int aad_len = json_without(raw, "ciphertext", g_work, sizeof g_work);
    if (b64_len < 0 || aad_len < 0) return -1;
    int n = b64_decode(g_b64, b64_len, g_buf, sizeof g_buf);
    if (n < 16 || (size_t)(n - 16) >= cap) return -1;
    uint8_t nonce[12];
    gcm_nonce(sequence, nonce);
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, g_session.down, 256);
    if (!rc) rc = mbedtls_gcm_auth_decrypt(&gcm, n - 16, nonce, 12, (uint8_t *)g_work, aad_len,
                                           g_buf + n - 16, 16, g_buf, (uint8_t *)plain);
    mbedtls_gcm_free(&gcm);
    if (rc) return -1;
    plain[n - 16] = 0;
    return 0;
}

typedef struct {
    double total_ms, encaps_ms;
    int offer_bytes, exchange_bytes;
} handshake_t;

static int handshake(const char *alg, handshake_t *result) {
    uint8_t nonce_raw[32];
    char nonce[65], q_alg[24], q_nonce[68], q_ts[24], q_sid[68], value[80];
    esp_fill_random(nonce_raw, sizeof nonce_raw);
    hexify(nonce_raw, 32, nonce);
    snprintf(q_alg, sizeof q_alg, "\"%s\"", alg);
    snprintf(q_nonce, sizeof q_nonce, "\"%s\"", nonce);
    snprintf(q_ts, sizeof q_ts, "%lld", (long long)time(NULL));
    member_t hello[7] = {{"v", "1"}, {"kind", "\"hello\""}, {"device", "\"" DEVICE "\""},
                         {"algorithm", q_alg}, {"nonce", q_nonce}, {"ts", q_ts}};

    drain_inbox();
    int64_t start = esp_timer_get_time(), deadline = start + TIMEOUT_MS * 1000LL;
    int n = signed_message(hello, 6, g_out, sizeof g_out);
    if (n < 0 || esp_mqtt_client_publish(g_mqtt, TOPIC_UP, g_out, n, 1, 0) < 0) return -1;

    message_t offer;
    if (wait_kind("offer", &offer, deadline)) return -2;
    strncpy(g_offer, offer.data, sizeof g_offer - 1);
    result->offer_bytes = offer.len;
    free(offer.data);
    if (verify_signed(g_offer)) return -3;
    if (json_str(g_offer, "device", value, sizeof value) < 0 || strcmp(value, DEVICE)) return -3;
    if (json_str(g_offer, "algorithm", value, sizeof value) < 0 || strcmp(value, alg)) return -3;
    if (json_str(g_offer, "nonce", value, sizeof value) < 0 || strcmp(value, nonce)) return -3;
    if (json_str(g_offer, "sid", g_session.sid, sizeof g_session.sid) != 64) return -3;
    int b64_len = json_str(g_offer, "public", g_b64, sizeof g_b64);
    int pk_len = b64_len < 0 ? -1 : b64_decode(g_b64, b64_len, g_pk, sizeof g_pk);
    if (pk_len < 0) return -3;

    size_t ct_len, ss_len;
    int64_t enc_start = esp_timer_get_time();
    if (encapsulate(alg, pk_len, &ct_len, &ss_len)) return -4;
    result->encaps_ms = (esp_timer_get_time() - enc_start) / 1000.0;

    /* exchange: base64 ciphertext, quoted, written straight into g_b64 */
    g_b64[0] = '"';
    int c = b64_encode(g_ct, ct_len, g_b64 + 1, sizeof g_b64 - 3);
    if (c < 0) return -5;
    g_b64[c + 1] = '"';
    g_b64[c + 2] = 0;
    snprintf(q_sid, sizeof q_sid, "\"%s\"", g_session.sid);
    snprintf(q_ts, sizeof q_ts, "%lld", (long long)time(NULL));
    member_t exchange[8] = {{"v", "1"}, {"kind", "\"exchange\""}, {"device", "\"" DEVICE "\""},
                            {"sid", q_sid}, {"algorithm", q_alg}, {"ciphertext", g_b64},
                            {"ts", q_ts}};
    n = signed_message(exchange, 7, g_exchange, sizeof g_exchange);
    if (n < 0) return -5;
    result->exchange_bytes = n;

    /* Keys bound to the transcript: SHA-256 of canonical {"exchange": ..., "offer": ...}. */
    uint8_t digest[32], okm[64];
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    mbedtls_sha256_update(&sha, (const uint8_t *)"{\"exchange\":", 12);
    mbedtls_sha256_update(&sha, (const uint8_t *)g_exchange, n);
    mbedtls_sha256_update(&sha, (const uint8_t *)",\"offer\":", 9);
    mbedtls_sha256_update(&sha, (const uint8_t *)g_offer, strlen(g_offer));
    mbedtls_sha256_update(&sha, (const uint8_t *)"}", 1);
    mbedtls_sha256_finish(&sha, digest);
    mbedtls_sha256_free(&sha);
    static const char info[] = "pqc-iot/v1/aes-256-gcm/up+down";
    if (mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), digest, 32, g_ss, ss_len,
                     (const uint8_t *)info, sizeof info - 1, okm, 64))
        return -6;
    memcpy(g_session.up, okm, 32);
    memcpy(g_session.down, okm + 32, 32);
    g_session.alg = alg;

    if (esp_mqtt_client_publish(g_mqtt, TOPIC_UP, g_exchange, n, 1, 0) < 0) return -1;
    message_t ready;
    if (wait_kind("ready", &ready, deadline)) return -7;
    char plain[64];
    int rc = open_down(ready.data, "ready", 0, plain, sizeof plain);
    free(ready.data);
    if (rc || !strstr(plain, "\"ready\":true")) return -8;
    g_session.sequence = 0;
    g_session.created_us = esp_timer_get_time();
    result->total_ms = (g_session.created_us - start) / 1000.0;
    return 0;
}

static double g_temperature, g_humidity; /* last simulated reading, shown in demo mode */

static int send_telemetry(int padding, double *rtt_ms, int *wire_bytes) {
    int sequence = ++g_session.sequence;
    struct timeval now;
    gettimeofday(&now, NULL);
    /* Readings are simulated on the ESP32 (no sensor attached). Same payload shape as
     * device.py: {"humidity","padding","temperature","ts"}. */
    g_humidity = 45 + (esp_random() % 1000) / 100.0 - 5;
    g_temperature = 22 + (esp_random() % 400) / 100.0 - 2;
    int plen = snprintf(g_payload, sizeof g_payload, "{\"humidity\":%.2f,\"padding\":\"",
                        g_humidity);
    memset(g_payload + plen, 'x', padding);
    plen += padding;
    plen += snprintf(g_payload + plen, sizeof g_payload - plen,
                     "\",\"temperature\":%.2f,\"ts\":%lld.%03ld}", g_temperature,
                     (long long)now.tv_sec, (long)(now.tv_usec / 1000));
    const char *payload = g_payload;

    char q_alg[24], q_sid[68], q_seq[16];
    snprintf(q_alg, sizeof q_alg, "\"%s\"", g_session.alg);
    snprintf(q_sid, sizeof q_sid, "\"%s\"", g_session.sid);
    snprintf(q_seq, sizeof q_seq, "%d", sequence);
    member_t header[8] = {{"v", "1"}, {"kind", "\"data\""}, {"device", "\"" DEVICE "\""},
                          {"sid", q_sid}, {"algorithm", q_alg}, {"seq", q_seq},
                          {"direction", "\"up\""}};

    int64_t start = esp_timer_get_time();
    int aad_len = canonical(header, 7, g_work, sizeof g_work);
    uint8_t nonce[12], tag[16];
    gcm_nonce(sequence, nonce);
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, g_session.up, 256);
    if (!rc) rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plen, nonce, 12,
                                            (uint8_t *)g_work, aad_len, (uint8_t *)payload,
                                            g_buf, 16, tag);
    mbedtls_gcm_free(&gcm);
    if (rc) return -1;
    memcpy(g_buf + plen, tag, 16);
    g_b64[0] = '"';
    int c = b64_encode(g_buf, plen + 16, g_b64 + 1, sizeof g_b64 - 3);
    g_b64[c + 1] = '"';
    g_b64[c + 2] = 0;
    header[7].key = "ciphertext";
    header[7].value = g_b64;
    int n = canonical(header, 8, g_out, sizeof g_out);
    if (n < 0 || esp_mqtt_client_publish(g_mqtt, TOPIC_UP, g_out, n, 1, 0) < 0) return -2;

    int64_t deadline = start + TIMEOUT_MS * 1000LL;
    message_t ack;
    while (!wait_kind("ack", &ack, deadline)) {
        char plain[64];
        rc = open_down(ack.data, "ack", sequence, plain, sizeof plain);
        free(ack.data);
        if (!rc && strstr(plain, "\"accepted\":true")) {
            *rtt_ms = (esp_timer_get_time() - start) / 1000.0;
            *wire_bytes = n;
            return 0;
        }
    }
    return -3;
}

/* ---------------------------------------------------------------- experiment */

static int run_handshake(const char *alg, int round) {
    handshake_t hs = {0};
    int rc = handshake(alg, &hs);
    if (rc) printf("HSFAIL,%s,%d,%d\n", alg, round, rc);
    else
        printf("HS,%s,%d,%.2f,%.2f,%d,%d\n", alg, round, hs.total_ms, hs.encaps_ms,
               hs.offer_bytes, hs.exchange_bytes);
    vTaskDelay(pdMS_TO_TICKS(HELLO_GAP_MS));
    return rc;
}

/* ---------------------------------------------------------------- live demonstration */

#define DEMO_INTERVAL_MS 3000

/* Continuous sensor: a reading every 3 s, keys 1/2/3 on the serial console switch the KEM
 * (new handshake), session renewed every 3 minutes like device.py. Runs until reset. */
static void demo_loop(void) {
    int alg = 1; /* ml-kem-768 */
    int need_handshake = 1;
    int64_t next_reading = 0;
    printf("DEMO,tryb demonstracyjny: klawisze 1=x25519 2=ml-kem-768 3=hqc-128\n");
    for (;;) {
        uint8_t key;
        if (uart_read_bytes(UART_NUM_0, &key, 1, 0) == 1 && key >= '1' && key <= '3') {
            alg = key - '1';
            need_handshake = 1;
            printf("DEMO,zmiana algorytmu na %s\n", ALGORITHMS[alg]);
        }
        if (!(xEventGroupGetBits(g_events) & EV_MQTT)) {
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }
        if (need_handshake || esp_timer_get_time() - g_session.created_us > SESSION_RENEW_US) {
            handshake_t hs = {0};
            int rc = handshake(ALGORITHMS[alg], &hs);
            if (rc) {
                printf("DEMO,handshake %s nieudany (kod %d), ponawiam\n", ALGORITHMS[alg], rc);
                vTaskDelay(pdMS_TO_TICKS(HELLO_GAP_MS));
                continue;
            }
            printf("DEMO,sesja %s zestawiona: handshake %.0f ms (obliczenia na ESP32 %.0f ms), "
                   "offer %d B, exchange %d B\n", ALGORITHMS[alg], hs.total_ms, hs.encaps_ms,
                   hs.offer_bytes, hs.exchange_bytes);
            memory(ALGORITHMS[alg]);
            need_handshake = 0;
            next_reading = 0;
        }
        if (esp_timer_get_time() >= next_reading) {
            double rtt;
            int bytes, rc = send_telemetry(0, &rtt, &bytes);
            if (rc) {
                printf("DEMO,odczyt #%d bez potwierdzenia (kod %d), nowa sesja\n",
                       g_session.sequence, rc);
                need_handshake = 1;
            } else {
                printf("DEMO,odczyt #%d: %.2f C, %.2f %% | AES-256-GCM %d B | potwierdzony, "
                       "RTT %.1f ms\n", g_session.sequence, g_temperature, g_humidity, bytes, rtt);
            }
            next_reading = esp_timer_get_time() + DEMO_INTERVAL_MS * 1000LL;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static void protocol_task(void *arg) {
    printf("INFO,proto_stack,%d\n", PROTO_STACK);
    connect_network();
    memory("connected");
    if ((intptr_t)arg == 'D') demo_loop();

    /* 1. Handshake cost, order rotated every round. */
    for (int round = 1; round <= HS_ROUNDS; round++)
        for (int k = 0; k < 3; k++) run_handshake(ALGORITHMS[(round + k) % 3], round);
    memory("handshakes");

    /* 2. Telemetry round trips per payload size, one fresh session per block. */
    for (int p = 0; p < (int)(sizeof PADDINGS / sizeof *PADDINGS); p++) {
        for (int k = 0; k < 3; k++) {
            const char *alg = ALGORITHMS[(p + k) % 3];
            if (run_handshake(alg, 0)) continue;
            for (int i = 1; i <= RTT_COUNT; i++) {
                if (esp_timer_get_time() - g_session.created_us > SESSION_RENEW_US &&
                    run_handshake(alg, 0))
                    break;
                double rtt;
                int bytes, rc = send_telemetry(PADDINGS[p], &rtt, &bytes);
                if (rc) printf("RTTFAIL,%s,%d,%d,%d\n", alg, PADDINGS[p], i, rc);
                else printf("RTT,%s,%d,%d,%.2f,%d\n", alg, PADDINGS[p], g_session.sequence, rtt,
                            bytes);
                vTaskDelay(pdMS_TO_TICKS(RTT_INTERVAL_MS));
            }
        }
    }
    memory("end");
    printf("DONE\n");
    vTaskDelete(NULL);
}

void app_main(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    g_events = xEventGroupCreate();
    g_inbox = xQueueCreate(8, sizeof(message_t));
    /* Opening/closing the serial port resets the board; start only on an explicit command
     * ('S' = measurement series, 'D' = live demo), so an accidental reset never runs a second
     * session concurrently with another device using the same identity. */
    uart_driver_install(UART_NUM_0, 256, 0, 0, NULL, 0);
    printf("\nREADY\n");
    uint8_t command = 0;
    while (command != 'S' && command != 'D') uart_read_bytes(UART_NUM_0, &command, 1, portMAX_DELAY);
    printf("\nBEGIN\n");
    printf("INFO,free_heap_boot,%u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_8BIT));
    /* Allocate the big stack first, while the heap is still unfragmented. */
    if (xTaskCreatePinnedToCore(protocol_task, "pqc", PROTO_STACK, (void *)(intptr_t)command, 5,
                                NULL, 1) != pdPASS) {
        printf("ERROR,cannot allocate %d byte protocol stack\n", PROTO_STACK);
    }
}

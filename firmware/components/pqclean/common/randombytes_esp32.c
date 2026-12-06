#include "randombytes.h"

#include "esp_random.h"

/* PQClean randomness source backed by the ESP32 hardware RNG. Without Wi-Fi/BT running the
 * RNG is not a full entropy source; acceptable for benchmarking, not for production keys. */
int randombytes(uint8_t *output, size_t n) {
    esp_fill_random(output, n);
    return 0;
}

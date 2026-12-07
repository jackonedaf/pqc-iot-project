# Monocypher 4.0.2 (unmodified, CC0 / BSD-2-Clause): fast portable X25519 for the ESP32.
idf_component_register(SRCS "monocypher.c" INCLUDE_DIRS ".")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)

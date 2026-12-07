idf_component_register(SRCS "main.c" INCLUDE_DIRS "."
                       REQUIRES pqclean monocypher mbedtls mqtt esp_wifi esp_netif esp_event
                                esp_timer nvs_flash esp_hw_support lwip driver)
if(HQC_STATIC_SCRATCH)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PROTO_STACK=40960)
endif()

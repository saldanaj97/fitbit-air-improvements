/*
 * Applied after Golden Gate's gg_dtls_default_config_v3.h (MBEDTLS_USER_CONFIG_FILE).
 * Ferry compiles out Mbed TLS debug output so no handshake detail can reach a log.
 */
#undef MBEDTLS_DEBUG_C

/*
 * Swift Packet Callback Bridge Header
 */

#ifndef SWIFT_PACKET_BRIDGE_H
#define SWIFT_PACKET_BRIDGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * C trampoline function that forwards packets to Swift
 */
void c_packet_callback_trampoline(const uint8_t* data, uint32_t length, void* context);

/**
 * Register Swift handler function
 */
void register_swift_packet_handler(void (*handler)(const uint8_t*, uint32_t, void*));

/**
 * Get trampoline function pointer
 */
void* get_packet_callback_trampoline(void);

#ifdef __cplusplus
}
#endif

#endif /* SWIFT_PACKET_BRIDGE_H */

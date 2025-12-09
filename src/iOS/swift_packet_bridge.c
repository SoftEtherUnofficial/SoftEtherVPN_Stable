/*
 * Swift Packet Callback Bridge
 * 
 * This file provides a C trampoline function that can be called from C code
 * and forwards to Swift via a stored function pointer.
 */

#include "swift_packet_bridge.h"
#include "utils/vpn_logging.h"
#include <stdint.h>
#include <stdio.h>

// Function pointer to Swift handler (set by Swift)
static void (*g_swift_packet_handler)(const uint8_t*, uint32_t, void*) = NULL;

/**
 * C trampoline function called by packet_adapter_ios.c
 * This forwards to the Swift handler function
 */
void c_packet_callback_trampoline(const uint8_t* data, uint32_t length, void* context) {
    LOG_INFO("TRAMPOLINE", "🔵 Called with data=%p, length=%u, context=%p", data, length, context);
    
    if (g_swift_packet_handler) {
        LOG_INFO("TRAMPOLINE", "🔵 Forwarding to Swift handler at %p", g_swift_packet_handler);
        g_swift_packet_handler(data, length, context);
        LOG_INFO("TRAMPOLINE", "✅ Swift handler returned");
    } else {
        LOG_ERROR("TRAMPOLINE", "❌ No Swift handler registered!");
    }
}

/**
 * Swift calls this to register its handler function
 */
void register_swift_packet_handler(void (*handler)(const uint8_t*, uint32_t, void*)) {
    LOG_INFO("TRAMPOLINE", "📝 Registering Swift handler: %p", handler);
    g_swift_packet_handler = handler;
}

/**
 * Get the trampoline function pointer (for Swift to pass to ios_adapter_set_packet_callback)
 */
void* get_packet_callback_trampoline(void) {
    LOG_INFO("TRAMPOLINE", "📤 Returning trampoline function pointer: %p", (void*)c_packet_callback_trampoline);
    return (void*)c_packet_callback_trampoline;
}

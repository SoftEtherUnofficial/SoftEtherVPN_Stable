/*
 * iOS Network Extension Packet Adapter Header
 * 
 * Provides PACKET_ADAPTER interface for iOS NetworkExtension integration
 */

#ifndef PACKET_ADAPTER_IOS_H
#define PACKET_ADAPTER_IOS_H

#ifdef __cplusplus
extern "C" {
#endif

// Forward declaration
typedef struct PACKET_ADAPTER PACKET_ADAPTER;

/**
 * Create a new iOS packet adapter
 * 
 * This adapter bridges iOS NEPacketTunnelProvider with SoftEther's
 * synchronous PACKET_ADAPTER interface using lock-free queues.
 * 
 * @return PACKET_ADAPTER instance or NULL on failure
 */
PACKET_ADAPTER* NewIosPacketAdapter(void);

/**
 * Register callback for event-driven packet delivery (Server → iOS direction)
 * 
 * Instead of polling with ios_adapter_get_outgoing_packet(), Swift can register
 * a callback that will be invoked directly from the C layer when packets arrive.
 * 
 * @param callback C function pointer called with (data, length, context) when packets arrive
 * @param context User data pointer passed to callback (typically Swift class instance)
 */
void ios_adapter_set_packet_callback(void (*callback)(const uint8_t*, uint32_t, void*), void* context);

/**
 * Register BATCH callback for high-performance packet delivery (Server → iOS)
 * 
 * CRITICAL OPTIMIZATION: Delivers multiple packets in a single Swift callback,
 * dramatically reducing context-switching overhead. At 400ms latency, batching
 * is essential to achieve acceptable throughput.
 * 
 * @param callback C function pointer called with (packets[], lengths[], count, context)
 * @param context User data pointer passed to callback
 */
void ios_adapter_set_batch_callback(void (*callback)(const uint8_t**, const uint32_t*, uint32_t, void*), void* context);

/**
 * Get current queue depth (number of packets waiting in uplink queue)
 * 
 * Use this to detect queue saturation BEFORE packets start dropping.
 * iOS → Server queue capacity: 2048 packets (~4MB)
 * 
 * @return Number of packets currently queued (0 = empty, 2048 = full)
 */
uint32_t ios_adapter_get_queue_depth(void);

#ifdef __cplusplus
}
#endif

#endif // PACKET_ADAPTER_IOS_H

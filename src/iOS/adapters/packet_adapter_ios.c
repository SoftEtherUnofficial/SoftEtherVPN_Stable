/*
 * iOS Network Extension Packet Adapter for SoftEther VPN
 * 
 * This adapter bridges iOS NEPacketTunnelProvider (callback-based async)
 * with SoftEther's PACKET_ADAPTER (synchronous polling).
 * 
 * Thread-safe packet queues handle async→sync conversion.
 * Swift calls inject_packet (iOS→SoftEther), polls get_outgoing_packet (SoftEther→iOS).
 */

#include <Mayaqua/Mayaqua.h>
#include <Cedar/Cedar.h>
#include "../utils/vpn_logging.h"
#include "../../VirtualTap/include/virtual_tap.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <errno.h>
#include <sys/time.h>
#include <time.h>
#include <stdatomic.h>  // C11 atomics for lock-free queue
#include <dispatch/dispatch.h>  // GCD semaphore for event signaling

// iOS Network Extension memory limit: 50MB total (HARD LIMIT - jetsam kills at 50MB)
// iOS Memory Budget: 50MB hard limit (jetsam kills at 50MB)
// BALANCED: Larger queue for burst absorption during speed tests
// Memory: Queues (512×1504×2=1.5MB) + batch buffers (64×1500=96KB) + runtime (~15MB)
//       = ~17MB for packet adapter, SoftEther uses ~20MB, leaves ~13MB headroom
#ifdef UNIX_IOS
    #define MAX_PACKET_QUEUE_SIZE 512       // iOS: 512 packets (handles burst during speed test transitions)
    #define IOS_MAX_PACKET_SIZE 1500        // iOS: Standard Ethernet MTU
    #define IOS_ADAPTER_PACKET_QUEUE_SIZE 512
#else
    #define MAX_PACKET_QUEUE_SIZE 4096      // macOS: 8MB per queue (more headroom)
    #define IOS_MAX_PACKET_SIZE 2048        // macOS: Larger packets OK
    #define IOS_ADAPTER_PACKET_QUEUE_SIZE 4096
#endif

// ============================================================================
// Event-Driven Packet Queue (Atomic Ring Buffer + Semaphore Signaling)
// ============================================================================
// Lock-free atomics for queue operations + dispatch_semaphore for event notification
// Consumer blocks on semaphore_wait() instead of polling - TRUE event-driven design

// Performance: Reduce logging overhead (500+ logs during 6s connection = 83 logs/sec)
// Solution: Track aggregate statistics, log every 100th packet
static _Atomic uint64_t g_log_sample_counter = 0;
static _Atomic uint64_t g_total_packets_tx = 0;
static _Atomic uint64_t g_total_packets_rx = 0;
static _Atomic uint64_t g_total_bytes_tx = 0;
static _Atomic uint64_t g_total_bytes_rx = 0;

// DEBUG MODE: Detailed logging for performance analysis
#define PERFORMANCE_DEBUG 1

#ifdef PERFORMANCE_DEBUG
    #define LOG_SAMPLE_RATE 500  // Log every 500th packet for performance analysis
    #define PERF_LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "[PERF] " fmt, ##__VA_ARGS__)
#else
    #define LOG_SAMPLE_RATE 50000  // Production: minimal logging
    #define PERF_LOG(fmt, ...) ((void)0)
#endif

// Throughput tracking
static _Atomic uint64_t g_last_stats_time = 0;
static _Atomic uint64_t g_last_rx_bytes = 0;
static _Atomic uint64_t g_last_tx_bytes = 0;
static _Atomic uint64_t g_batch_callback_count = 0;
static _Atomic uint64_t g_batch_total_packets = 0;
static _Atomic uint64_t g_getpacket_calls = 0;
static _Atomic uint64_t g_putpacket_calls = 0;

// iOS logging (printf doesn't work in Network Extensions - use os_log instead)
#include <os/log.h>
#define LOG_INFO(tag, fmt, ...) os_log(OS_LOG_DEFAULT, "[" tag "] " fmt, ##__VA_ARGS__)
#define LOG_ERROR(tag, fmt, ...) os_log_error(OS_LOG_DEFAULT, "[" tag "] ERROR: " fmt, ##__VA_ARGS__)
#define LOG_DEBUG(tag, fmt, ...) os_log_debug(OS_LOG_DEFAULT, "[" tag "] " fmt, ##__VA_ARGS__)

typedef struct {
    uint8_t data[IOS_MAX_PACKET_SIZE];
    uint32_t length;
} QueuedPacket;

typedef struct {
    QueuedPacket packets[MAX_PACKET_QUEUE_SIZE];
    _Atomic uint32_t head;  // Read position (consumer)
    _Atomic uint32_t tail;  // Write position (producer)
    dispatch_semaphore_t packet_available;  // Signaled when packet enqueued (event-driven!)
} PacketQueue;

static PacketQueue* packet_queue_create(void) {
    PacketQueue* q = (PacketQueue*)calloc(1, sizeof(PacketQueue));
    if (!q) return NULL;
    
    // Initialize atomic variables
    atomic_init(&q->head, 0);
    atomic_init(&q->tail, 0);
    
    // Create semaphore for event signaling (starts at 0)
    q->packet_available = dispatch_semaphore_create(0);
    if (!q->packet_available) {
        free(q);
        return NULL;
    }
    
    return q;
}

static void packet_queue_destroy(PacketQueue* q) {
    if (!q) return;
    if (q->packet_available) {
        dispatch_release(q->packet_available);
    }
    free(q);
}

// Lock-free enqueue: Returns 0 on success, -1 if invalid params
// When queue is full, DROP OLDEST packet (overwrite) instead of dropping newest
// This is better for streaming/real-time - stale data is useless anyway
static int packet_queue_enqueue(PacketQueue* q, const uint8_t* data, uint32_t length, bool blocking) {
    if (!q || !data || length == 0 || length > IOS_MAX_PACKET_SIZE) {
        return -1;
    }
    
    // Load current tail (where we'll write)
    uint32_t current_tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    uint32_t next_tail = (current_tail + 1) % MAX_PACKET_QUEUE_SIZE;
    
    // Check if queue is full (next_tail would equal head)
    uint32_t current_head = atomic_load_explicit(&q->head, memory_order_acquire);
    if (next_tail == current_head) {
        // Queue full - advance head to drop oldest packet (overwrite mode)
        // This ensures newest data always gets through
        uint32_t new_head = (current_head + 1) % MAX_PACKET_QUEUE_SIZE;
        atomic_compare_exchange_strong_explicit(&q->head, &current_head, new_head,
                                                 memory_order_release, memory_order_relaxed);
        // Note: if CAS fails, another thread already advanced head - that's fine
    }
    
    // Write packet data (safe because we haven't updated tail yet)
    memcpy(q->packets[current_tail].data, data, length);
    q->packets[current_tail].length = length;
    
    // Atomically update tail to make packet visible to consumers
    atomic_store_explicit(&q->tail, next_tail, memory_order_release);
    
    // CRITICAL FIX: Restore semaphore signaling for event-driven I/O
    // This wakes blocked readers immediately, eliminating CPU busy-wait spinning
    // iOS 50MB memory limit makes busy-waiting catastrophic
    dispatch_semaphore_signal(q->packet_available);
    
    return 0;
}

// Lock-free dequeue: Returns packet length (>0), 0 if empty, -1 on error
// Uses atomic operations - NO LOCKS!
static int packet_queue_dequeue(PacketQueue* q, uint8_t* buffer, uint32_t buffer_size, int timeout_ms) {
    if (!q || !buffer || buffer_size < IOS_MAX_PACKET_SIZE) {
        LOG_ERROR("IOS_ADAPTER", "packet_queue_dequeue: Invalid params: q=%p buffer=%p size=%u", q, buffer, buffer_size);
        return -1;
    }
    
    // Load current head (where we'll read from)
    uint32_t current_head = atomic_load_explicit(&q->head, memory_order_acquire);
    uint32_t current_tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    
    // Check if queue is empty
    if (current_head == current_tail) {
        return 0;  // Empty
    }
    
    // Read packet data
    QueuedPacket* pkt = &q->packets[current_head];
    uint32_t length = pkt->length;
    
    if (length == 0 || length > IOS_MAX_PACKET_SIZE) {
        LOG_ERROR("IOS_ADAPTER", "packet_queue_dequeue: Invalid packet length: %u", length);
        // Skip corrupted packet
        uint32_t next_head = (current_head + 1) % MAX_PACKET_QUEUE_SIZE;
        atomic_store_explicit(&q->head, next_head, memory_order_release);
        return -1;
    }
    
    memcpy(buffer, pkt->data, length);
    
    // Atomically update head to mark packet as consumed
    uint32_t next_head = (current_head + 1) % MAX_PACKET_QUEUE_SIZE;
    atomic_store_explicit(&q->head, next_head, memory_order_release);
    
    return (int)length;
}

// Lock-free batch dequeue: Dequeue multiple packets in one atomic operation
// Returns number of packets dequeued (0 if empty, up to max_packets)
// packets_out: array of pointers to packet data (caller allocates array)
// lengths_out: array to store packet lengths (caller allocates array)
// This amortizes atomic overhead across multiple packets (32-128 packets per operation)
static uint32_t packet_queue_dequeue_batch(PacketQueue* q, 
                                           uint8_t** packets_out, 
                                           uint32_t* lengths_out,
                                           uint32_t max_packets) {
    if (!q || !packets_out || !lengths_out || max_packets == 0) {
        return 0;
    }
    
    // Load current positions atomically
    uint32_t current_head = atomic_load_explicit(&q->head, memory_order_acquire);
    uint32_t current_tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    
    // Calculate available packets
    uint32_t available;
    if (current_tail >= current_head) {
        available = current_tail - current_head;
    } else {
        available = MAX_PACKET_QUEUE_SIZE - current_head + current_tail;
    }
    
    if (available == 0) {
        return 0;  // Queue empty
    }
    
    // Dequeue up to max_packets or all available
    uint32_t to_dequeue = (available < max_packets) ? available : max_packets;
    uint32_t dequeued = 0;
    uint32_t head = current_head;
    
    while (dequeued < to_dequeue) {
        QueuedPacket* pkt = &q->packets[head];
        uint32_t length = pkt->length;
        
        // Validate packet
        if (length == 0 || length > IOS_MAX_PACKET_SIZE) {
            // Skip corrupted packet
            head = (head + 1) % MAX_PACKET_QUEUE_SIZE;
            continue;
        }
        
        // Return pointer to packet data (zero-copy within queue)
        packets_out[dequeued] = pkt->data;
        lengths_out[dequeued] = length;
        dequeued++;
        
        head = (head + 1) % MAX_PACKET_QUEUE_SIZE;
    }
    
    // Atomically update head to mark all packets as consumed
    atomic_store_explicit(&q->head, head, memory_order_release);
    
    return dequeued;
}

// ============================================================================
// Packet Buffer Pool (Eliminate malloc/free overhead)
// ============================================================================

typedef struct {
    uint8_t buffer[IOS_MAX_PACKET_SIZE];
    uint32_t size;
    bool in_use;
} PacketBuffer;

typedef struct {
    PacketBuffer buffers[MAX_PACKET_QUEUE_SIZE];
    pthread_mutex_t lock;
    uint32_t total_buffers;
    uint32_t buffers_in_use;
    uint64_t acquire_count;
    uint64_t release_count;
    uint64_t acquire_failed;
} PacketPool;

static PacketPool* packet_pool_create(void) {
    PacketPool* pool = (PacketPool*)calloc(1, sizeof(PacketPool));
    if (!pool) return NULL;
    
    pthread_mutex_init(&pool->lock, NULL);
    pool->total_buffers = MAX_PACKET_QUEUE_SIZE;
    
    // All buffers start as available (in_use = false)
    for (uint32_t i = 0; i < MAX_PACKET_QUEUE_SIZE; i++) {
        pool->buffers[i].in_use = false;
    }
    
    return pool;
}

static void packet_pool_destroy(PacketPool* pool) {
    if (!pool) return;
    pthread_mutex_destroy(&pool->lock);
    free(pool);
}

// ENABLED: Buffer pool to eliminate malloc/free overhead
// Acquire a buffer from the pool (zero-cost compared to malloc)
static PacketBuffer* packet_pool_acquire(PacketPool* pool) {
    if (!pool) return NULL;
    
    pthread_mutex_lock(&pool->lock);
    
    // Find first available buffer
    for (uint32_t i = 0; i < pool->total_buffers; i++) {
        if (!pool->buffers[i].in_use) {
            pool->buffers[i].in_use = true;
            pool->buffers_in_use++;
            pool->acquire_count++;
            pthread_mutex_unlock(&pool->lock);
            return &pool->buffers[i];
        }
    }
    
    // No buffers available
    pool->acquire_failed++;
    pthread_mutex_unlock(&pool->lock);
    return NULL;
}

// Release a buffer back to the pool
static void packet_pool_release(PacketPool* pool, PacketBuffer* buf) {
    if (!pool || !buf) return;
    
    pthread_mutex_lock(&pool->lock);
    
    // Validate buffer is from this pool
    if (buf >= &pool->buffers[0] && buf < &pool->buffers[pool->total_buffers]) {
        buf->in_use = false;
        pool->buffers_in_use--;
        pool->release_count++;
    }
    
    pthread_mutex_unlock(&pool->lock);
}

// ============================================================================
// iOS Adapter Context
// ============================================================================

// Callback function pointers for packet delivery
typedef void (*PacketDeliveryCallback)(const uint8_t* packet, uint32_t length, void* context);
// BATCH callback: delivers multiple packets in one Swift call (CRITICAL for performance)
typedef void (*BatchPacketDeliveryCallback)(const uint8_t** packets, const uint32_t* lengths, uint32_t count, void* context);

// DHCP state
typedef struct {
    uint32_t client_ip;       // Assigned IP address (network byte order)
    uint32_t subnet_mask;     // Subnet mask (network byte order)
    uint32_t gateway;         // Gateway IP (network byte order)
    uint32_t dns_server1;     // Primary DNS (network byte order)
    uint32_t dns_server2;     // Secondary DNS (network byte order)
    uint32_t dhcp_server;     // DHCP server IP (network byte order)
    bool valid;               // True if DHCP info has been received
    uint32_t xid;             // DHCP transaction ID
    uint8_t client_mac[6];    // Client MAC address
    bool offer_received;      // True if we received DHCP OFFER (need to send REQUEST)
    bool request_sent;        // True if we sent DHCP REQUEST (waiting for ACK)
    uint64_t last_discover_time;  // Tick64() when last DISCOVER was sent
    uint64_t last_request_time;   // Tick64() when last REQUEST was sent
} DHCPState;

typedef struct {
    SESSION* session;
    CANCEL* cancel;
    
    // EVENT-DRIVEN: Direct callback instead of queue+polling
    PacketDeliveryCallback packet_callback;  // Single packet (deprecated)
    BatchPacketDeliveryCallback batch_callback;  // BATCH delivery (PERFORMANCE CRITICAL)
    void* callback_context;
    
    // Outgoing batch accumulator (Server → iOS batching)
    // OPTIMIZED: Pre-allocated buffers to eliminate malloc/free overhead
    uint8_t* pending_packets[64];   // Array of packet pointers (reduced from 256)
    uint32_t pending_lengths[64];   // Array of packet lengths (reduced from 256)
    uint32_t pending_count;         // Current batch size
    uint64_t last_flush_time;       // Tick64() of last flush
    bool flush_scheduled;
    
    // Pre-allocated buffer pool for batch packets (avoids malloc in hot path)
    uint8_t batch_buffer_pool[64][IOS_MAX_PACKET_SIZE];  // 64 × 1.5KB = 96KB (reduced from 128)
    bool batch_buffer_used[64];  // Track which buffers are in use
    
    // Immediate delivery - no async thread needed (iOS packetFlow handles batching)
    
    PacketQueue* incoming_queue;  // iOS → SoftEther (packets from NEPacketTunnelFlow)
    PacketQueue* outgoing_queue;  // SoftEther → iOS (DEPRECATED - using callbacks now)
    
    // Packet buffer pool (eliminates malloc/free overhead)
    PacketPool* packet_pool;
    
    // Batch dequeue caches (amortizes lock overhead across packets)
    // Memory-optimized: 64 packets per batch for iOS 50MB limit
    #define BATCH_CACHE_SIZE 64  // 64×8bytes = 512 bytes per array
    
    // Outgoing batch cache (iOS → Server)
    uint8_t* outgoing_batch_packets[BATCH_CACHE_SIZE];
    uint32_t outgoing_batch_lengths[BATCH_CACHE_SIZE];
    uint32_t outgoing_batch_count;
    uint32_t outgoing_batch_index;
    
    // Incoming batch cache (Server → iOS)  
    uint8_t* incoming_batch_packets[BATCH_CACHE_SIZE];
    uint32_t incoming_batch_lengths[BATCH_CACHE_SIZE];
    uint32_t incoming_batch_count;
    uint32_t incoming_batch_index;
    
    uint64_t batch_dequeue_count;  // Statistics: total batch operations
    uint64_t full_batch_count;     // Statistics: 16-packet batches delivered
    uint64_t partial_batch_count;  // Statistics: <16 packet batches delivered
    
    // VirtualTap L2↔L3 translator
    VirtualTap* translator;
    uint64_t l2_to_l3_translated;  // Statistics: Ethernet→IP conversions
    uint64_t l3_to_l2_translated;  // Statistics: IP→Ethernet conversions
    uint64_t arp_packets_handled;  // Statistics: ARP requests handled internally
    uint64_t arp_replies_sent;     // Statistics: ARP replies sent back to server
    
    // DHCP state
    DHCPState dhcp_state;
    pthread_mutex_t dhcp_mutex;
    
    // Statistics
    uint64_t packets_received;    // Total packets received from iOS
    uint64_t packets_sent;        // Total packets sent to iOS
    uint64_t bytes_received;
    uint64_t bytes_sent;
    uint64_t queue_drops_in;      // Dropped packets (incoming queue full)
    uint64_t queue_drops_out;     // Dropped packets (outgoing queue full)
    
    bool initialized;
} IOS_ADAPTER_CONTEXT;

static IOS_ADAPTER_CONTEXT* global_ios_adapter_ctx = NULL;

// ============================================================================
// DHCP Packet Parsing
// ============================================================================

// DHCP message types
#define DHCP_DISCOVER 1
#define DHCP_OFFER    2
#define DHCP_REQUEST  3
#define DHCP_ACK      5

// Parse DHCP options and extract network configuration
static bool parse_dhcp_packet(const uint8_t* data, uint32_t length, DHCPState* dhcp) {
    // Minimum DHCP packet: 14 (Ethernet) + 20 (IP) + 8 (UDP) + 236 (DHCP minimum) = 278
    if (length < 278) return false;
    
    // Skip Ethernet header (14 bytes)
    const uint8_t* ip_header = data + 14;
    
    // Verify IPv4
    if ((ip_header[0] >> 4) != 4) return false;
    
    // Get IP header length
    uint32_t ip_hdr_len = (ip_header[0] & 0x0F) * 4;
    
    // Check if it's UDP (protocol 17)
    if (ip_header[9] != 17) return false;
    
    const uint8_t* udp_header = ip_header + ip_hdr_len;
    
    // Check UDP ports (68 = client, 67 = server)
    uint16_t src_port = (udp_header[0] << 8) | udp_header[1];
    uint16_t dst_port = (udp_header[2] << 8) | udp_header[3];
    
    // Only parse DHCP replies (server → client)
    if (src_port != 67 || dst_port != 68) return false;
    
    const uint8_t* dhcp_packet = udp_header + 8;
    uint32_t dhcp_len = length - (uint32_t)(dhcp_packet - data);
    
    if (dhcp_len < 236) return false;
    
    // Parse DHCP fields
    // uint8_t op = dhcp_packet[0];  // 2 = BOOTREPLY
    uint32_t xid = (dhcp_packet[4] << 24) | (dhcp_packet[5] << 16) | 
                   (dhcp_packet[6] << 8) | dhcp_packet[7];
    
    // Verify XID matches our request (if we sent one)
    if (dhcp->xid != 0 && dhcp->xid != xid) {
        return false;  // Not our transaction
    }
    
    // Extract yiaddr (your IP address) - offered IP
    uint32_t your_ip = (dhcp_packet[16] << 24) | (dhcp_packet[17] << 16) |
                       (dhcp_packet[18] << 8) | dhcp_packet[19];
    
    // Extract siaddr (server IP address)
    uint32_t server_ip = (dhcp_packet[20] << 24) | (dhcp_packet[21] << 16) |
                         (dhcp_packet[22] << 8) | dhcp_packet[23];
    
    // Parse DHCP options (starts at offset 236)
    if (dhcp_len < 240) return false;
    
    // Check magic cookie (0x63825363)
    if (dhcp_packet[236] != 0x63 || dhcp_packet[237] != 0x82 ||
        dhcp_packet[238] != 0x53 || dhcp_packet[239] != 0x63) {
        return false;
    }
    
    // Parse options
    uint32_t offset = 240;
    uint8_t msg_type = 0;
    uint32_t subnet_mask = 0;
    uint32_t gateway = 0;
    uint32_t dns1 = 0, dns2 = 0;
    
    while (offset < dhcp_len) {
        uint8_t option = dhcp_packet[offset++];
        
        if (option == 0xFF) break;  // End option
        if (option == 0x00) continue;  // Pad option
        
        if (offset >= dhcp_len) break;
        uint8_t opt_len = dhcp_packet[offset++];
        
        if (offset + opt_len > dhcp_len) break;
        
        switch (option) {
            case 53:  // DHCP Message Type
                if (opt_len >= 1) {
                    msg_type = dhcp_packet[offset];
                }
                break;
                
            case 1:  // Subnet Mask
                if (opt_len >= 4) {
                    subnet_mask = (dhcp_packet[offset] << 24) | (dhcp_packet[offset + 1] << 16) |
                                  (dhcp_packet[offset + 2] << 8) | dhcp_packet[offset + 3];
                }
                break;
                
            case 3:  // Router (Gateway)
                if (opt_len >= 4) {
                    gateway = (dhcp_packet[offset] << 24) | (dhcp_packet[offset + 1] << 16) |
                              (dhcp_packet[offset + 2] << 8) | dhcp_packet[offset + 3];
                }
                break;
                
            case 6:  // DNS Servers
                if (opt_len >= 4) {
                    dns1 = (dhcp_packet[offset] << 24) | (dhcp_packet[offset + 1] << 16) |
                           (dhcp_packet[offset + 2] << 8) | dhcp_packet[offset + 3];
                }
                if (opt_len >= 8) {
                    dns2 = (dhcp_packet[offset + 4] << 24) | (dhcp_packet[offset + 5] << 16) |
                           (dhcp_packet[offset + 6] << 8) | dhcp_packet[offset + 7];
                }
                break;
        }
        
        offset += opt_len;
    }
    
    // Only process DHCP OFFER (2) or ACK (5)
    if (msg_type == DHCP_OFFER || msg_type == DHCP_ACK) {
        dhcp->client_ip = your_ip;
        dhcp->subnet_mask = subnet_mask;
        dhcp->gateway = gateway;
        dhcp->dns_server1 = dns1;  // Use server-provided DNS (no fallback!)
        dhcp->dns_server2 = dns2;
        dhcp->dhcp_server = server_ip;
        
        if (msg_type == DHCP_OFFER) {
            dhcp->offer_received = true;
            dhcp->request_sent = false;
            dhcp->valid = false;  // Not valid until we get ACK
        } else if (msg_type == DHCP_ACK) {
            dhcp->valid = true;  // ACK confirms configuration
        }
        
        LOG_INFO("IOS_ADAPTER", "DHCP %s received: IP=%u.%u.%u.%u, GW=%u.%u.%u.%u, Mask=%u.%u.%u.%u, DNS1=%u.%u.%u.%u, DNS2=%u.%u.%u.%u",
               msg_type == DHCP_OFFER ? "OFFER" : "ACK",
               (your_ip >> 24) & 0xFF, (your_ip >> 16) & 0xFF, (your_ip >> 8) & 0xFF, your_ip & 0xFF,
               (gateway >> 24) & 0xFF, (gateway >> 16) & 0xFF, (gateway >> 8) & 0xFF, gateway & 0xFF,
               (subnet_mask >> 24) & 0xFF, (subnet_mask >> 16) & 0xFF, (subnet_mask >> 8) & 0xFF, subnet_mask & 0xFF,
               (dns1 >> 24) & 0xFF, (dns1 >> 16) & 0xFF, (dns1 >> 8) & 0xFF, dns1 & 0xFF,
               (dns2 >> 24) & 0xFF, (dns2 >> 16) & 0xFF, (dns2 >> 8) & 0xFF, dns2 & 0xFF);
        
        return true;
    }
    
    return false;
}

/**
 * Generate and send DHCP DISCOVER packet to request IP configuration
 * Called during adapter initialization to actively request DHCP from VPN server
 */
static void send_dhcp_discover(IOS_ADAPTER_CONTEXT* ctx) {
    if (!ctx || !ctx->outgoing_queue) {
        LOG_ERROR("IOS_ADAPTER", "Cannot send DHCP DISCOVER - invalid context");
        return;
    }
    
    // Generate random transaction ID
    uint32_t xid = (uint32_t)time(NULL) ^ (uint32_t)((uintptr_t)ctx);
    
    // Use VirtualTap's MAC address (already stored in ctx->dhcp_state.client_mac during init)
    // DO NOT generate new random MAC - server must see consistent MAC
    uint8_t client_mac[6];
    memcpy(client_mac, ctx->dhcp_state.client_mac, 6);
    
    // Store XID for matching responses
    ctx->dhcp_state.xid = xid;
    
    // Build DHCP DISCOVER packet
    // Ethernet (14) + IP (20) + UDP (8) + DHCP (236 base + options)
    uint8_t packet[590];
    memset(packet, 0, sizeof(packet));
    
    uint8_t* ptr = packet;
    
    // === Ethernet Header (14 bytes) ===
    memset(ptr, 0xFF, 6);              // Destination: Broadcast
    memcpy(ptr + 6, client_mac, 6);    // Source: Our MAC
    ptr[12] = 0x08;                    // EtherType: IPv4 (0x0800)
    ptr[13] = 0x00;
    ptr += 14;
    
    // === IPv4 Header (20 bytes) ===
    ptr[0] = 0x45;                     // Version=4, IHL=5
    ptr[1] = 0x00;                     // DSCP/ECN
    // Total Length: PLACEHOLDER (will be calculated after DHCP options)
    size_t ip_len_offset = (ptr - packet) + 2;
    ptr[2] = 0x00; ptr[3] = 0x00;
    ptr[4] = ptr[5] = 0x00;            // Identification
    ptr[6] = 0x40; ptr[7] = 0x00;      // Flags: Don't Fragment
    ptr[8] = 0x40;                     // TTL: 64
    ptr[9] = 0x11;                     // Protocol: UDP (17)
    ptr[10] = ptr[11] = 0x00;          // Checksum (calculated later)
    memset(ptr + 12, 0, 4);            // Source IP: 0.0.0.0
    memset(ptr + 16, 0xFF, 4);         // Dest IP: 255.255.255.255
    ptr += 20;
    
    // === UDP Header (8 bytes) ===
    ptr[0] = 0x00; ptr[1] = 0x44;      // Source Port: 68 (DHCP client)
    ptr[2] = 0x00; ptr[3] = 0x43;      // Dest Port: 67 (DHCP server)
    // Length: PLACEHOLDER (will be calculated after DHCP options)
    size_t udp_len_offset = (ptr - packet) + 4;
    ptr[4] = 0x00; ptr[5] = 0x00;
    ptr[6] = ptr[7] = 0x00;            // Checksum: 0 (optional for IPv4)
    ptr += 8;
    
    // === DHCP Packet (300 bytes) ===
    ptr[0] = 0x01;                     // op: BOOTREQUEST (1)
    ptr[1] = 0x01;                     // htype: Ethernet (1)
    ptr[2] = 0x06;                     // hlen: 6 (MAC length)
    ptr[3] = 0x00;                     // hops: 0
    
    // Transaction ID (4 bytes)
    ptr[4] = (xid >> 24) & 0xFF;
    ptr[5] = (xid >> 16) & 0xFF;
    ptr[6] = (xid >> 8) & 0xFF;
    ptr[7] = xid & 0xFF;
    
    ptr[8] = ptr[9] = 0x00;            // secs: 0
    ptr[10] = 0x80; ptr[11] = 0x00;    // flags: Broadcast (0x8000)
    
    memset(ptr + 12, 0, 4);            // ciaddr: 0.0.0.0
    memset(ptr + 16, 0, 4);            // yiaddr: 0.0.0.0
    memset(ptr + 20, 0, 4);            // siaddr: 0.0.0.0
    memset(ptr + 24, 0, 4);            // giaddr: 0.0.0.0
    
    // chaddr: Client MAC address (16 bytes, only first 6 used)
    memcpy(ptr + 28, client_mac, 6);
    memset(ptr + 34, 0, 10);
    
    memset(ptr + 44, 0, 192);          // sname + file: zeros
    
    // Magic cookie (offset 236)
    ptr[236] = 0x63;
    ptr[237] = 0x82;
    ptr[238] = 0x53;
    ptr[239] = 0x63;
    
    // === DHCP Options ===
    uint8_t* opt = ptr + 240;
    
    // Option 53: DHCP Message Type = DISCOVER (1)
    *opt++ = 53; *opt++ = 1; *opt++ = 1;
    
    // Option 55: Parameter Request List
    *opt++ = 55; *opt++ = 4;
    *opt++ = 1;   // Subnet Mask
    *opt++ = 3;   // Router
    *opt++ = 6;   // DNS Server
    *opt++ = 15;  // Domain Name
    
    // Option 255: End
    *opt++ = 255;
    
    uint32_t packet_length = (uint32_t)(opt - packet);
    
    // NOW update IP and UDP length fields (they were placeholders)
    uint16_t ip_total_len = packet_length - 14;  // Total packet minus Ethernet header
    uint16_t udp_len = packet_length - 14 - 20;  // Total minus Eth and IP headers
    
    packet[ip_len_offset] = (ip_total_len >> 8) & 0xFF;
    packet[ip_len_offset + 1] = ip_total_len & 0xFF;
    
    packet[udp_len_offset] = (udp_len >> 8) & 0xFF;
    packet[udp_len_offset + 1] = udp_len & 0xFF;
    
    // Calculate IP checksum (now that length is correct)
    uint8_t* ip_hdr = packet + 14;
    uint32_t ip_sum = 0;
    for (int i = 0; i < 20; i += 2) {
        ip_sum += (ip_hdr[i] << 8) | ip_hdr[i+1];
    }
    while (ip_sum >> 16) {
        ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
    }
    uint16_t ip_checksum = ~ip_sum;
    ip_hdr[10] = (ip_checksum >> 8) & 0xFF;
    ip_hdr[11] = ip_checksum & 0xFF;
    
    // CRITICAL FIX: Enqueue DHCP DISCOVER to INCOMING queue (iOS→Server), NOT outgoing!
    // incoming_queue = packets FROM iOS TO server (will be read by GetNextPacket)
    // outgoing_queue = packets FROM server TO iOS (written by PutPacket, read by iOS)
    int ret = packet_queue_enqueue(ctx->incoming_queue, packet, packet_length, false);
    
    if (ret == 0) {
        LOG_INFO("IOS_ADAPTER", "DHCP DISCOVER sent (xid=0x%08X, MAC=%02X:%02X:%02X:%02X:%02X:%02X)",
               xid,
               client_mac[0], client_mac[1], client_mac[2],
               client_mac[3], client_mac[4], client_mac[5]);
#ifdef DEBUG_DHCP_VERBOSE
        // Verbose DHCP debugging only in debug builds
        LOG_INFO("IOS_ADAPTER", "  [SIZE] Total=%u, Eth=14, IP=20, UDP=8, DHCP=%u",
                 packet_length, packet_length - 14 - 20 - 8);
        LOG_INFO("IOS_ADAPTER", "  [DHCP] op=%u, htype=%u, xid=0x%08X, flags=0x%04X",
                 packet[14+20+8], packet[14+20+8+1], xid, 0x8000);
        
        // Hex dump first 60 bytes of DHCP packet for debugging
        char hex_buf[256];
        int hex_len = (packet_length > 60) ? 60 : packet_length;
        char* p = hex_buf;
        for (int i = 0; i < hex_len && (p - hex_buf) < 240; i++) {
            p += snprintf(p, 4, "%02X ", packet[i]);
        }
        LOG_INFO("IOS_ADAPTER", "  [HEX] %s", hex_buf);
        LOG_INFO("IOS_ADAPTER", "  Enqueued to incoming_queue (will reach server via GetNextPacket)");
#endif
    } else {
        LOG_ERROR("IOS_ADAPTER", "Failed to enqueue DHCP DISCOVER packet");
    }
}

// Build and send DHCP REQUEST packet (after receiving OFFER)
static void send_dhcp_request(IOS_ADAPTER_CONTEXT* ctx) {
    if (!ctx || !ctx->outgoing_queue) {
        LOG_ERROR("IOS_ADAPTER", "Cannot send DHCP REQUEST - invalid context");
        return;
    }
    
    // Use stored values from DHCP OFFER
    uint32_t xid = ctx->dhcp_state.xid;
    uint8_t client_mac[6];
    memcpy(client_mac, ctx->dhcp_state.client_mac, 6);
    uint32_t requested_ip = ctx->dhcp_state.client_ip;
    uint32_t server_ip = ctx->dhcp_state.dhcp_server;
    
    // Build DHCP REQUEST packet
    uint8_t packet[590];
    memset(packet, 0, sizeof(packet));
    uint8_t* ptr = packet;
    
    // === Ethernet Header (14 bytes) ===
    memset(ptr, 0xFF, 6);              // Destination: Broadcast
    memcpy(ptr + 6, client_mac, 6);    // Source: Our MAC
    ptr[12] = 0x08; ptr[13] = 0x00;    // EtherType: IPv4
    ptr += 14;
    
    // === IPv4 Header (20 bytes) ===
    ptr[0] = 0x45;                     // Version=4, IHL=5
    ptr[1] = 0x00;                     // DSCP/ECN
    size_t ip_len_offset = (ptr - packet) + 2;
    ptr[2] = 0x00; ptr[3] = 0x00;      // Total Length: PLACEHOLDER
    ptr[4] = ptr[5] = 0x00;            // Identification
    ptr[6] = 0x40; ptr[7] = 0x00;      // Flags: Don't Fragment
    ptr[8] = 0x40;                     // TTL: 64
    ptr[9] = 0x11;                     // Protocol: UDP (17)
    ptr[10] = ptr[11] = 0x00;          // Checksum (calculated later)
    memset(ptr + 12, 0, 4);            // Source IP: 0.0.0.0
    memset(ptr + 16, 0xFF, 4);         // Dest IP: 255.255.255.255
    ptr += 20;
    
    // === UDP Header (8 bytes) ===
    ptr[0] = 0x00; ptr[1] = 0x44;      // Source Port: 68
    ptr[2] = 0x00; ptr[3] = 0x43;      // Dest Port: 67
    size_t udp_len_offset = (ptr - packet) + 4;
    ptr[4] = 0x00; ptr[5] = 0x00;      // Length: PLACEHOLDER
    ptr[6] = ptr[7] = 0x00;            // Checksum: 0
    ptr += 8;
    
    // === DHCP Packet ===
    ptr[0] = 0x01;                     // op: BOOTREQUEST
    ptr[1] = 0x01;                     // htype: Ethernet
    ptr[2] = 0x06;                     // hlen: 6
    ptr[3] = 0x00;                     // hops: 0
    
    // Transaction ID
    ptr[4] = (xid >> 24) & 0xFF;
    ptr[5] = (xid >> 16) & 0xFF;
    ptr[6] = (xid >> 8) & 0xFF;
    ptr[7] = xid & 0xFF;
    
    // secs, flags
    ptr[8] = 0x00; ptr[9] = 0x00;
    ptr[10] = 0x80; ptr[11] = 0x00;    // Broadcast flag
    
    // ciaddr, yiaddr, siaddr, giaddr (all zeros)
    for (int i = 12; i < 28; i++) ptr[i] = 0x00;
    
    // chaddr (client MAC)
    memcpy(ptr + 28, client_mac, 6);
    for (int i = 34; i < 44; i++) ptr[i] = 0x00;  // Padding
    
    // sname, file (zeros)
    for (int i = 44; i < 236; i++) ptr[i] = 0x00;
    
    // DHCP magic cookie
    ptr[236] = 0x63;
    ptr[237] = 0x82;
    ptr[238] = 0x53;
    ptr[239] = 0x63;
    
    // DHCP options
    uint8_t* opt = ptr + 240;
    
    // Option 53: DHCP Message Type = REQUEST (3)
    *opt++ = 53; *opt++ = 1; *opt++ = 3;
    
    // Option 50: Requested IP Address
    *opt++ = 50; *opt++ = 4;
    *opt++ = (requested_ip >> 24) & 0xFF;
    *opt++ = (requested_ip >> 16) & 0xFF;
    *opt++ = (requested_ip >> 8) & 0xFF;
    *opt++ = requested_ip & 0xFF;
    
    // Option 54: Server Identifier
    *opt++ = 54; *opt++ = 4;
    *opt++ = (server_ip >> 24) & 0xFF;
    *opt++ = (server_ip >> 16) & 0xFF;
    *opt++ = (server_ip >> 8) & 0xFF;
    *opt++ = server_ip & 0xFF;
    
    // Option 55: Parameter Request List
    *opt++ = 55; *opt++ = 4;
    *opt++ = 1;   // Subnet Mask
    *opt++ = 3;   // Router
    *opt++ = 6;   // DNS Server
    *opt++ = 15;  // Domain Name
    
    // Option 255: End
    *opt++ = 255;
    
    uint32_t packet_length = (uint32_t)(opt - packet);
    
    // Update IP and UDP lengths
    uint16_t ip_total_len = packet_length - 14;
    uint16_t udp_len = packet_length - 14 - 20;
    
    packet[ip_len_offset] = (ip_total_len >> 8) & 0xFF;
    packet[ip_len_offset + 1] = ip_total_len & 0xFF;
    
    packet[udp_len_offset] = (udp_len >> 8) & 0xFF;
    packet[udp_len_offset + 1] = udp_len & 0xFF;
    
    // Calculate IP checksum
    uint8_t* ip_hdr = packet + 14;
    uint32_t ip_sum = 0;
    for (int i = 0; i < 20; i += 2) {
        ip_sum += (ip_hdr[i] << 8) | ip_hdr[i+1];
    }
    while (ip_sum >> 16) {
        ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
    }
    uint16_t ip_checksum = ~ip_sum;
    ip_hdr[10] = (ip_checksum >> 8) & 0xFF;
    ip_hdr[11] = ip_checksum & 0xFF;
    
    // Enqueue to incoming queue (iOS→Server)
    int ret = packet_queue_enqueue(ctx->incoming_queue, packet, packet_length, false);
    
    if (ret == 0) {
        LOG_INFO("IOS_ADAPTER", "DHCP REQUEST sent (xid=0x%08X, IP=%u.%u.%u.%u, Server=%u.%u.%u.%u)",
               xid,
               (requested_ip >> 24) & 0xFF, (requested_ip >> 16) & 0xFF,
               (requested_ip >> 8) & 0xFF, requested_ip & 0xFF,
               (server_ip >> 24) & 0xFF, (server_ip >> 16) & 0xFF,
               (server_ip >> 8) & 0xFF, server_ip & 0xFF);
        ctx->dhcp_state.request_sent = true;
    } else {
        LOG_ERROR("IOS_ADAPTER", "Failed to enqueue DHCP REQUEST: ret=%d", ret);
    }
}

// ============================================================================
// FFI Bridge Functions (Called from Swift)
// ============================================================================

/**
 * Inject packet from iOS into SoftEther (iOS → VPN server direction)
 * Called from Swift PacketTunnelProvider when packetFlow.readPackets() receives data
 * Returns: 0 on success, -1 on error
 */
int ios_adapter_inject_packet(const uint8_t* data, uint32_t length) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        LOG_ERROR("IOS_ADAPTER", "inject_packet: Adapter not initialized");
        return -1;
    }
    
    if (!data || length == 0) {
        LOG_ERROR("IOS_ADAPTER", "inject_packet: Invalid packet (data=%p, len=%u)", data, length);
        return -1;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    
    // Track TX statistics with atomic counters
    static _Atomic uint64_t inject_count = 0;
    uint64_t count = atomic_fetch_add(&inject_count, 1) + 1;
    atomic_fetch_add(&g_total_packets_tx, 1);
    atomic_fetch_add(&g_total_bytes_tx, length);
    
    // BACKPRESSURE CHECK: Before enqueuing, check if queue is getting full
    // Return 1 (soft fail) if queue is >80% full to signal Swift to slow down
    // This prevents memory spikes during upload bursts at high latency
    uint32_t current_head = atomic_load_explicit(&ctx->incoming_queue->head, memory_order_acquire);
    uint32_t current_tail = atomic_load_explicit(&ctx->incoming_queue->tail, memory_order_acquire);
    uint32_t queue_used = (current_tail >= current_head) 
        ? (current_tail - current_head)
        : (MAX_PACKET_QUEUE_SIZE - current_head + current_tail);
    uint32_t queue_threshold = (MAX_PACKET_QUEUE_SIZE * 80) / 100;  // 80% threshold
    
    if (queue_used > queue_threshold) {
        // Queue is filling up - signal backpressure to Swift
        // Still enqueue the packet (will overwrite oldest if truly full)
        // but return 1 to tell Swift to slow down
        static _Atomic uint64_t backpressure_count = 0;
        uint64_t bp_count = atomic_fetch_add(&backpressure_count, 1) + 1;
        if (bp_count % 1000 == 1) {
            LOG_INFO("IOS_ADAPTER", "⚠️ BACKPRESSURE: queue %u/%u (>80%%), signaling Swift", 
                     queue_used, MAX_PACKET_QUEUE_SIZE);
        }
        
        // Still enqueue the packet
        packet_queue_enqueue(ctx->incoming_queue, data, length, false);
        ctx->packets_received++;
        ctx->bytes_received += length;
        Cancel(ctx->cancel);
        
        return 1;  // Soft fail - packet accepted but Swift should slow down
    }
    
    // Minimal logging: Every 50000th packet to reduce overhead (matching LOG_SAMPLE_RATE)
    if (count % LOG_SAMPLE_RATE == 1) {
        LOG_INFO("IOS_ADAPTER", "inject: #%llu %u bytes [TX: %llu pkts %llu bytes]", 
                 count, length,
                 (unsigned long long)atomic_load(&g_total_packets_tx),
                 (unsigned long long)atomic_load(&g_total_bytes_tx));
    }
    
#ifdef DEBUG_PACKET_HEX
    // Hex dump only in debug builds and only for first few packets
    if (count <= 5 && length >= 20) {
        LOG_INFO("IOS_ADAPTER", "  First 20 bytes: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X",
                 data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8], data[9],
                 data[10], data[11], data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19]);
        LOG_INFO("IOS_ADAPTER", "  IP version=%d, header_len=%d, total_len=%d", 
                 (data[0] >> 4), (data[0] & 0x0F) * 4, (data[2] << 8) | data[3]);
    }
#endif
    
    // Enqueue packet (non-blocking, overwrite oldest if full)
    int ret = packet_queue_enqueue(ctx->incoming_queue, data, length, false);
    
    if (ret == 0) {
        ctx->packets_received++;
        ctx->bytes_received += length;
        // Success - packet enqueued (oldest may have been dropped if queue was full)
        
        // Wake up SoftEther's GetNextPacket if it's waiting
        Cancel(ctx->cancel);
    } else {
        // Only happens for invalid params (NULL data, 0 length, too large)
        ctx->queue_drops_in++;
        LOG_ERROR("IOS_ADAPTER", "inject_packet: Invalid packet params (%u bytes)", length);
    }
    
    return ret;
}

/**
 * EVENT-DRIVEN: Register callback for packet delivery (replaces polling)
 * Swift calls this once to register a callback function.
 * When packets arrive, C calls Swift directly - NO QUEUE!
 */
void ios_adapter_set_packet_callback(void (*callback)(const uint8_t*, uint32_t, void*), void* context) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        LOG_ERROR("IOS_ADAPTER", "set_packet_callback: Adapter not initialized!");
        return;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    ctx->packet_callback = callback;
    ctx->callback_context = context;
    
    LOG_INFO("IOS_ADAPTER", "Packet callback registered: callback=%p context=%p (event-driven mode enabled!)", 
             callback, context);
}

void ios_adapter_set_batch_callback(void (*callback)(const uint8_t**, const uint32_t*, uint32_t, void*), void* context) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        LOG_ERROR("IOS_ADAPTER", "set_batch_callback: Adapter not initialized!");
        return;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    ctx->batch_callback = callback;
    ctx->callback_context = context;
    ctx->pending_count = 0;
    ctx->last_flush_time = 0;
    
    LOG_INFO("IOS_ADAPTER", "BATCH callback registered: callback=%p context=%p (HIGH-PERFORMANCE MODE!)", 
             callback, context);
}

/**
 * Retrieve outgoing packet from SoftEther to iOS (VPN server → iOS direction)
 * DEPRECATED: Use callback mechanism instead (ios_adapter_set_packet_callback)
 * Returns: Packet length (>0), 0 if no packet available, -1 on error
 */
int ios_adapter_get_outgoing_packet(uint8_t* buffer, uint32_t buffer_size) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        return -1;
    }
    
    if (!buffer || buffer_size < IOS_MAX_PACKET_SIZE) {
        return -1;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    
    // Dequeue packet (non-blocking)
    int length = packet_queue_dequeue(ctx->outgoing_queue, buffer, buffer_size, 0);
    
    if (length > 0) {
        ctx->packets_sent++;
        ctx->bytes_sent += length;
        
        // Check if this is a DHCP packet and parse it
        pthread_mutex_lock(&ctx->dhcp_mutex);
        if (!ctx->dhcp_state.valid) {
            // Try to parse DHCP info from this packet
            if (parse_dhcp_packet(buffer, length, &ctx->dhcp_state)) {
                LOG_INFO("IOS_ADAPTER", "DHCP configuration acquired!");
            }
        }
        pthread_mutex_unlock(&ctx->dhcp_mutex);
    }
    
    return length;
}

/**
 * EVENT-DRIVEN: Wait for packet availability (blocks until packet arrives or timeout)
 * Returns: 1 if packet available, 0 on timeout, -1 on error
 * 
 * Simple approach: Just check queue, don't consume semaphore here.
 * Swift will call this, see packets exist, then drain queue with readPacket loop.
 */
int ios_adapter_wait_for_packet(uint32_t timeout_ms) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        return -1;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    
    // Fast path: check if packets already in queue (lockfree peek)
    uint32_t current_head = atomic_load_explicit(&ctx->outgoing_queue->head, memory_order_acquire);
    uint32_t current_tail = atomic_load_explicit(&ctx->outgoing_queue->tail, memory_order_acquire);
    
    if (current_head != current_tail) {
        // Packets available NOW - return immediately without touching semaphore
        return 1;
    }
    
    // Queue empty - wait for signal
    if (timeout_ms == 0) {
        // Non-blocking: check semaphore without blocking
        long result = dispatch_semaphore_wait(ctx->outgoing_queue->packet_available, DISPATCH_TIME_NOW);
        return (result == 0) ? 1 : 0;
    } else {
        // Blocking with timeout: wait up to timeout_ms for a packet
        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeout_ms * NSEC_PER_MSEC);
        long result = dispatch_semaphore_wait(ctx->outgoing_queue->packet_available, timeout);
        
        // If semaphore signaled, packets should be available (check again to be sure)
        if (result == 0) {
            current_head = atomic_load_explicit(&ctx->outgoing_queue->head, memory_order_acquire);
            current_tail = atomic_load_explicit(&ctx->outgoing_queue->tail, memory_order_acquire);
            return (current_head != current_tail) ? 1 : 0;
        }
        
        return 0;  // Timeout
    }
}

/**
 * Get adapter statistics (for monitoring/debugging)
 */
void ios_adapter_get_stats(uint64_t* rx_packets, uint64_t* tx_packets,
                           uint64_t* rx_bytes, uint64_t* tx_bytes,
                           uint64_t* drops_in, uint64_t* drops_out) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        return;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    
    if (rx_packets) *rx_packets = ctx->packets_received;
    if (tx_packets) *tx_packets = ctx->packets_sent;
    if (rx_bytes) *rx_bytes = ctx->bytes_received;
    if (tx_bytes) *tx_bytes = ctx->bytes_sent;
    if (drops_in) *drops_in = ctx->queue_drops_in;
    if (drops_out) *drops_out = ctx->queue_drops_out;
}

/**
 * Get DHCP configuration (called by vpn_wrapper_get_dhcp_info)
 * Returns: 0 on success with valid DHCP data, -1 if not available
 */
int ios_adapter_get_dhcp_info(uint32_t* client_ip, uint32_t* subnet_mask,
                               uint32_t* gateway, uint32_t* dns_server1,
                               uint32_t* dns_server2) {
    if (!global_ios_adapter_ctx || !global_ios_adapter_ctx->initialized) {
        return -1;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = global_ios_adapter_ctx;
    
    pthread_mutex_lock(&ctx->dhcp_mutex);
    
    if (!ctx->dhcp_state.valid) {
        pthread_mutex_unlock(&ctx->dhcp_mutex);
        return -1;  // DHCP info not yet available
    }
    
    // Copy DHCP info
    if (client_ip) *client_ip = ctx->dhcp_state.client_ip;
    if (subnet_mask) *subnet_mask = ctx->dhcp_state.subnet_mask;
    if (gateway) *gateway = ctx->dhcp_state.gateway;
    if (dns_server1) *dns_server1 = ctx->dhcp_state.dns_server1;
    if (dns_server2) *dns_server2 = ctx->dhcp_state.dns_server2;
    
    pthread_mutex_unlock(&ctx->dhcp_mutex);
    
    return 0;
}

// ============================================================================
// SoftEther PACKET_ADAPTER Callbacks
// ============================================================================

/**
 * Initialize iOS adapter
 * NOTE: Actual initialization now happens in NewIosPacketAdapter()
 * This callback stores the session reference and sends DHCP DISCOVER
 */
static bool IosAdapterInit(SESSION* s) {
    if (!s) {
        LOG_ERROR("IOS_ADAPTER", "IosAdapterInit: Session is NULL");
        return false;
    }
    
    if (!s->PacketAdapter || !s->PacketAdapter->Param) {
        LOG_ERROR("IOS_ADAPTER", "IosAdapterInit: Adapter context not initialized");
        return false;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)s->PacketAdapter->Param;
    
    // Store session reference (needed for some operations)
    ctx->session = s;
    
    LOG_INFO("IOS_ADAPTER", "IosAdapterInit: Session attached (adapter already initialized)");
    
    // ===================================================================
    // CRITICAL: For Local Bridge mode (real LAN DHCP), client MUST send DHCP DISCOVER!
    // Only SecureNAT mode (virtual DHCP via IPC) doesn't need manual DHCP
    // Local Bridge forwards DHCP to physical network's DHCP server
    // ===================================================================
    LOG_INFO("IOS_ADAPTER", "IosAdapterInit: Sending DHCP DISCOVER for Local Bridge/real DHCP server");
    
    // Send DHCP DISCOVER to physical network's DHCP server (via Local Bridge)
    send_dhcp_discover(ctx);
    
    return true;
}

/**
 * Get cancel handle (for waking up blocked operations)
 */
static CANCEL* IosAdapterGetCancel(SESSION *s) {
    PACKET_ADAPTER *pa = s->PacketAdapter;
    if (!s || !pa || !pa->Param) return NULL;
    
    IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)pa->Param;
    return ctx->cancel;
}

/**
 * Get next packet from iOS (to send to VPN server)
 * SoftEther calls this repeatedly to poll for incoming packets
 * 
 * RETURN VALUES:
 * - >0: Packet size (success, *data points to packet buffer)
 * - 0: No packet available (normal, not an error - will be called again)
 * - UINT_MAX: Fatal error (causes pa_fail=1 and session termination)
 * 
 * PRIORITY: Check outgoing queue FIRST (for DHCP DISCOVER), then incoming queue (from iOS)
 */
static UINT IosAdapterGetNextPacket(SESSION *s, void **data) {
    // GetNextPacket is called every ~1ms - no logging needed for normal calls
    
    PACKET_ADAPTER *pa = s->PacketAdapter;
    if (!s || !pa || !pa->Param || !data) {
        LOG_ERROR("IOS_ADAPTER", "GetNextPacket: FATAL - Invalid parameters (s=%p pa=%p data=%p)", s, pa, data);
        return INFINITE;
    }

    IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)pa->Param;
    
    // NOTE: Timeout check removed from GetNextPacket for performance
    // GetNextPacket runs every ~1ms, making timeout checks here very expensive
    // Timeout is handled in PutPacket instead (only when packets arrive)
    
    // Allocate buffer for dequeue
    uint8_t buffer[IOS_MAX_PACKET_SIZE];
    int length = 0;  // Declare length at function scope
    
    // ===================================================================
    // DHCP STATE MACHINE: Generate DHCP REQUEST when OFFER received
    // ===================================================================
    if (ctx->dhcp_state.offer_received && !ctx->dhcp_state.request_sent) {
        LOG_INFO("IOS_ADAPTER", "GetNextPacket: DHCP OFFER received, sending DHCP REQUEST synchronously");
        send_dhcp_request(ctx);
        // Continue to process the REQUEST packet that was just enqueued
        // Don't return 0 - fall through to dequeue logic below
    }
    
    // ===================================================================
    // PRIORITY 0: Flush incomplete batches with adaptive timeout
    // ===================================================================
    // BACKUP FLUSH: Only flush if packets are stuck for too long
    // Primary flush happens in PutPacket(NULL) at end of receive iteration
    // This is just a safety net for edge cases
    
    if (ctx->batch_callback && ctx->pending_count > 0) {
        uint64_t now = Tick64();
        uint64_t time_since_last_flush = now - ctx->last_flush_time;
        
        // Only flush if:
        // 1. Batch is full (64 packets) - always flush full batches
        // 2. OR: Packets stuck >10ms - safety net (PutPacket NULL should flush sooner)
        bool should_flush = (ctx->pending_count >= 64) || (time_since_last_flush >= 10);
        
        if (should_flush) {
            ctx->batch_callback((const uint8_t**)ctx->pending_packets, ctx->pending_lengths,
                               ctx->pending_count, ctx->callback_context);
            
            // Mark buffers as available
            for (uint32_t i = 0; i < ctx->pending_count; i++) {
                ctx->batch_buffer_used[i] = false;
            }
            ctx->pending_count = 0;
            ctx->last_flush_time = now;
        }
    }
    
    // ===================================================================
    // PRIORITY 1: Check outgoing batch cache first (amortizes lock overhead)
    // ===================================================================
    if (ctx->outgoing_batch_index < ctx->outgoing_batch_count) {
        // Return packet from cache (already dequeued in batch)
        uint8_t* cached_packet = ctx->outgoing_batch_packets[ctx->outgoing_batch_index];
        uint32_t cached_length = ctx->outgoing_batch_lengths[ctx->outgoing_batch_index];
        ctx->outgoing_batch_index++;
        
        // Allocate and copy (SessionMain expects Malloc'd data)
        void* packet = Malloc(cached_length);
        if (!packet) {
            LOG_ERROR("IOS_ADAPTER", "GetNextPacket: MALLOC FAILED for %u bytes", cached_length);
            return INFINITE;
        }
        memcpy(packet, cached_packet, cached_length);
        *data = packet;
        
        // Cached packet delivery - no logging needed (too frequent)
        
        return cached_length;
    }
    
    // ===================================================================
    // PRIORITY 2: Batch dequeue from outgoing queue (32-128 packets at once)
    // ===================================================================
    ctx->outgoing_batch_count = packet_queue_dequeue_batch(
        ctx->outgoing_queue,
        ctx->outgoing_batch_packets,
        ctx->outgoing_batch_lengths,
        BATCH_CACHE_SIZE
    );
    
    if (ctx->outgoing_batch_count > 0) {
        ctx->outgoing_batch_index = 0;
        ctx->batch_dequeue_count++;
        
        // Log batch operations only occasionally
        if (ctx->batch_dequeue_count % 1000 == 0) {
            LOG_INFO("IOS_ADAPTER", "GetNextPacket: BATCH #%llu: dequeued %u packets",
                     ctx->batch_dequeue_count, ctx->outgoing_batch_count);
        }
        
        // Return first packet from batch
        uint8_t* first_packet = ctx->outgoing_batch_packets[0];
        uint32_t first_length = ctx->outgoing_batch_lengths[0];
        ctx->outgoing_batch_index = 1;  // Next call will get packet 1
        
        // Allocate and copy (SessionMain expects Malloc'd data)
        void* packet = Malloc(first_length);
        if (!packet) {
            LOG_ERROR("IOS_ADAPTER", "GetNextPacket: MALLOC FAILED for %u bytes", first_length);
            return INFINITE;
        }
        memcpy(packet, first_packet, first_length);
        *data = packet;
        return first_length;
    }
    
    // ===================================================================
    // PRIORITY 3: Check incoming batch cache (from iOS device)
    // ===================================================================
    if (ctx->incoming_batch_index < ctx->incoming_batch_count) {
        // Return packet from cache
        uint8_t* cached_packet = ctx->incoming_batch_packets[ctx->incoming_batch_index];
        uint32_t cached_length = ctx->incoming_batch_lengths[ctx->incoming_batch_index];
        ctx->incoming_batch_index++;
        
        // Process packet (L3→L2 translation, etc.)
        // Copy to temp buffer for processing
        uint8_t temp_buffer[IOS_MAX_PACKET_SIZE];
        memcpy(temp_buffer, cached_packet, cached_length);
        
        // Continue with normal packet processing below...
        length = cached_length;
        memcpy(buffer, temp_buffer, cached_length);
        goto process_incoming_packet;
    }
    
    // ===================================================================
    // PRIORITY 4: Batch dequeue from incoming queue (32-128 packets at once)
    // ===================================================================
    ctx->incoming_batch_count = packet_queue_dequeue_batch(
        ctx->incoming_queue,
        ctx->incoming_batch_packets,
        ctx->incoming_batch_lengths,
        BATCH_CACHE_SIZE
    );
    
    if (ctx->incoming_batch_count > 0) {
        ctx->incoming_batch_index = 0;
        ctx->batch_dequeue_count++;
        
        // Log batch operations
        if (ctx->batch_dequeue_count % 1000 == 0) {
            LOG_INFO("IOS_ADAPTER", "GetNextPacket: INCOMING BATCH #%llu: dequeued %u packets",
                     ctx->batch_dequeue_count, ctx->incoming_batch_count);
        }
        
        // Process first packet from batch
        uint8_t* first_packet = ctx->incoming_batch_packets[0];
        uint32_t first_length = ctx->incoming_batch_lengths[0];
        ctx->incoming_batch_index = 1;
        
        // Copy for processing
        length = first_length;
        memcpy(buffer, first_packet, first_length);
        // Fall through to process_incoming_packet
    } else {
        // ===================================================================
        // � CRITICAL PERFORMANCE FIX: Non-blocking semaphore check
        // 
        // BEFORE: 1ms blocking wait throttled download to ~1.75 Mbps
        // AFTER: Non-blocking check allows SessionMain to poll server at full speed
        // 
        // SessionMain alternates:
        //   1. GetNextPacket() - check for iOS → Server packets (us)
        //   2. ReceiveFromServer() + PutPacket() - Server → iOS (download!)
        // 
        // By returning immediately when queue is empty, SessionMain can:
        // - Check server socket for incoming data (download bandwidth)
        // - Come back to check client queue again
        // - Tight loop = maximum throughput in both directions
        // ===================================================================
        
        // ZERO-TIMEOUT: Just check if data is ready, don't block at all
        // SessionMain will use select() to wait for server socket OR Cancel() event
        uint32_t current_head = atomic_load_explicit(&ctx->incoming_queue->head, memory_order_acquire);
        uint32_t current_tail = atomic_load_explicit(&ctx->incoming_queue->tail, memory_order_acquire);
        
        if (current_head == current_tail) {
            // Queue empty - return 0 immediately, SessionMain will block on select()
            return 0;
        }
        
        // Queue has data - dequeue batch
        ctx->incoming_batch_count = packet_queue_dequeue_batch(
            ctx->incoming_queue,
            ctx->incoming_batch_packets,
            ctx->incoming_batch_lengths,
            BATCH_CACHE_SIZE
        );
        
        if (ctx->incoming_batch_count > 0) {
            ctx->incoming_batch_index = 1;
            uint8_t* first_packet = ctx->incoming_batch_packets[0];
            uint32_t first_length = ctx->incoming_batch_lengths[0];
            length = first_length;
            memcpy(buffer, first_packet, first_length);
            goto process_incoming_packet;
        }
        
        return 0;
    }
    
    // Set length variable for processing
    // int length = ctx->incoming_batch_count > 0 ? first_length : cached_length;

process_incoming_packet:
    {
    // Got a packet
    static _Atomic uint64_t get_count = 0;
    uint64_t count = atomic_fetch_add(&get_count, 1) + 1;
    
    // ===================================================================
    // CRITICAL: Detect packet type (L2 Ethernet vs L3 IP)
    // - VirtualTap ARP replies are FULL ETHERNET FRAMES (60 bytes, starts with MAC address)
    // - iOS tunnel packets are IP PACKETS (starts with 0x4X for IPv4)
    // ===================================================================
    bool is_ethernet_frame = false;
    bool is_ip_packet = false;
    
    if (length >= 14) {
        // Check if it looks like an Ethernet frame:
        // - Length >= 60 (minimum Ethernet frame size)
        // - Starts with MAC address (first byte can be anything)
        // - Byte 12-13 contain EtherType (0x0800=IP, 0x0806=ARP)
        uint16_t ethertype = (buffer[12] << 8) | buffer[13];
        if (length >= 60 && (ethertype == 0x0800 || ethertype == 0x0806 || ethertype == 0x86dd)) {
            is_ethernet_frame = true;
            // Sample logging: every 100th frame
            if (count % LOG_SAMPLE_RATE == 1) {
                LOG_INFO("IOS_ADAPTER", "GetNextPacket: ETHERNET FRAME #%llu: %d bytes, EtherType=0x%04X (%s)",
                         count, length, ethertype,
                         (ethertype == 0x0800 ? "IPv4" : (ethertype == 0x0806 ? "ARP" : "IPv6")));
            }
        }
    }
    
    if (!is_ethernet_frame && length >= 20) {
        // Check if it's an IPv4 packet (version field = 4)
        uint8_t version = buffer[0] >> 4;
        if (version == 4) {
            is_ip_packet = true;
            // Sample logging: every 100th packet
            if (count % LOG_SAMPLE_RATE == 1) {
                LOG_INFO("IOS_ADAPTER", "GetNextPacket: IP PACKET #%llu: %d bytes (needs L3→L2 translation)",
                         count, length);
            }
        }
    }
    
    if (!is_ethernet_frame && !is_ip_packet) {
        LOG_ERROR("IOS_ADAPTER", "GetNextPacket: UNKNOWN packet type (len=%d, first_byte=0x%02X)",
                 length, buffer[0]);
        return INFINITE;
    }
    
    // === Handle Ethernet frames (ARP replies from VirtualTap) ===
    if (is_ethernet_frame) {
        // Packet is already a complete Ethernet frame - send as-is!
        void* packet = Malloc(length);
        if (!packet) {
            LOG_ERROR("IOS_ADAPTER", "GetNextPacket: MALLOC FAILED for %d bytes", length);
            return INFINITE;
        }
        memcpy(packet, buffer, length);
        *data = packet;
        // Success - no need for per-packet success log
        return length;
    }
    
#ifdef DEBUG_PACKET_HEX
    // Log first 20 bytes of IP packet for debugging (first 3 packets only)
    if (count <= 3 && length >= 20) {
        LOG_INFO("IOS_ADAPTER", "GetNextPacket: First 20 bytes: %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X",
                 buffer[0], buffer[1], buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7], buffer[8], buffer[9],
                 buffer[10], buffer[11], buffer[12], buffer[13], buffer[14], buffer[15], buffer[16], buffer[17], buffer[18], buffer[19]);
        LOG_INFO("IOS_ADAPTER", "GetNextPacket: IP version=%d, header_len=%d", (buffer[0] >> 4), (buffer[0] & 0x0F) * 4);
    }
#endif
    
    // === VirtualTap L3→L2 Translation ===
    // Convert IP packet from iOS to Ethernet frame for SoftEther
    // iOS NEPacketTunnelProvider provides pure IP packets (L3)
    // SoftEther SessionMain expects Ethernet frames (L2)
    uint8_t eth_frame_buf[IOS_MAX_PACKET_SIZE];
    
    int32_t eth_len = virtual_tap_ip_to_ethernet(
        ctx->translator,
        buffer,
        length,
        eth_frame_buf,
        sizeof(eth_frame_buf)
    );
    
    if (eth_len < 0) {
        LOG_ERROR("IOS_ADAPTER", "GetNextPacket: VirtualTap L3→L2 translation failed (error=%d)", eth_len);
        LOG_ERROR("IOS_ADAPTER", "GetNextPacket: Translator=%p, IP packet length=%d", ctx->translator, length);
        return INFINITE; // Translation error = fatal
    }
    
    // Successfully translated IP→Ethernet
    ctx->l3_to_l2_translated++;
    // Sample logging for translation: every 100th packet
    if (ctx->l3_to_l2_translated % LOG_SAMPLE_RATE == 1) {
        LOG_INFO("IOS_ADAPTER", "GetNextPacket: Translated L3→L2: %d bytes IP → %d bytes Ethernet (total: %llu)",
                 length, eth_len, ctx->l3_to_l2_translated);
    }
    
    // Allocate memory for Ethernet frame (SoftEther will free this with Free())
    void* packet = Malloc(eth_len);
    if (!packet) {
        LOG_ERROR("IOS_ADAPTER", "GetNextPacket: MALLOC FAILED for %d bytes", eth_len);
        return INFINITE; // Out of memory = fatal
    }
    
    memcpy(packet, eth_frame_buf, eth_len);
    *data = packet;
    
    // Return success - packet ready (no need for per-packet success log)
    return eth_len;
    }
}

/**
 * Put packet to iOS (received from VPN server)
 * SoftEther calls this when it has a packet to send to the device
 * 
 * NOTE: SoftEther may call this with NULL data or size=0 for control/keepalive purposes.
 * We must return true for these cases to avoid setting pa_fail=1.
 */
static bool IosAdapterPutPacket(SESSION *s, void *data, UINT size) {
    static UINT64 put_count = 0;
    put_count++;
    
    // PRODUCTION: Logging disabled - 700+ logs/sec caused iOS to kill extension at 50MB
    // Aggregate statistics are logged below every LOG_SAMPLE_RATE packets
    
    PACKET_ADAPTER *pa = s->PacketAdapter;
    if (!s || !pa || !pa->Param) {
        LOG_ERROR("IOS_ADAPTER", "PutPacket: FATAL - Invalid session or adapter (s=%p pa=%p)", s, pa);
        return false;
    }
    
    // Handle NULL/empty packets - this is the "flush" signal from SessionMain
    // Called after all packets in ReceivedBlocks have been processed
    // CRITICAL: Flush any pending batch NOW to minimize latency
    if (!data || size == 0) {
        IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)pa->Param;
        if (ctx && ctx->batch_callback && ctx->pending_count > 0) {
            // FLUSH ALL PENDING PACKETS from this iteration
            // This ensures ALL packets from one ConnectionReceive go in ONE batch
            // Eliminates multiple small batches and reduces callback overhead
            atomic_fetch_add(&g_batch_callback_count, 1);
            atomic_fetch_add(&g_batch_total_packets, ctx->pending_count);
            
            ctx->batch_callback((const uint8_t**)ctx->pending_packets, ctx->pending_lengths, 
                               ctx->pending_count, ctx->callback_context);
            
            // Mark buffers as available for reuse
            for (uint32_t i = 0; i < ctx->pending_count; i++) {
                ctx->batch_buffer_used[i] = false;
            }
            ctx->pending_count = 0;
            ctx->last_flush_time = Tick64();
        }
        return true;
    }
    
    IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)pa->Param;
    
    // Track statistics (aggregated logging reduces overhead from 500+ logs/connection to ~5)
    atomic_fetch_add(&g_total_packets_rx, 1);
    atomic_fetch_add(&g_total_bytes_rx, size);
    
    // Sample logging: Log every 100th packet instead of all (99% reduction)
    if (put_count % LOG_SAMPLE_RATE == 1) {
        LOG_INFO("IOS_ADAPTER", "PutPacket: PACKET #%llu FROM SERVER: %u bytes (L2 Ethernet) [Stats: %llu pkts, %llu bytes total]", 
                 put_count, size, 
                 (unsigned long long)atomic_load(&g_total_packets_rx),
                 (unsigned long long)atomic_load(&g_total_bytes_rx));
    }
    
#ifdef DEBUG_PACKET_HEX
    // Hex dump only in debug builds - this is VERY expensive (80+ log lines per packet)
    const uint8_t* pkt = (const uint8_t*)data;
    if (size > 0 && put_count % 1000 == 1) {  // Only every 1000th packet even in debug
        char hex_buf[512];
        char* p = hex_buf;
        int hex_len = (size > 80) ? 80 : size;
        for (int i = 0; i < hex_len && (p - hex_buf) < 500; i++) {
            p += snprintf(p, 4, "%02X ", pkt[i]);
            if ((i + 1) % 16 == 0 && i < hex_len - 1) {
                LOG_INFO("IOS_ADAPTER", "  [HEX+%02d] %s", i - 15, hex_buf);
                p = hex_buf;
            }
        }
        if (p > hex_buf) {
            LOG_INFO("IOS_ADAPTER", "  [HEX+%02d] %s", ((hex_len - 1) / 16) * 16, hex_buf);
        }
        
        // Decode Ethernet header
        if (size >= 14) {
            LOG_INFO("IOS_ADAPTER", "  [ETH] Dst=%02X:%02X:%02X:%02X:%02X:%02X Src=%02X:%02X:%02X:%02X:%02X:%02X Type=0x%04X",
                     pkt[0], pkt[1], pkt[2], pkt[3], pkt[4], pkt[5],
                     pkt[6], pkt[7], pkt[8], pkt[9], pkt[10], pkt[11],
                     (pkt[12] << 8) | pkt[13]);
        }
    }
#endif
    
    // === MTU Validation ===
    // Reject oversized packets BEFORE VirtualTap translation to prevent crashes
    // MTU = 1450 bytes (IP) + 14 bytes (Ethernet) = 1464 bytes maximum L2 frame
    if (size > 1464) {
        LOG_ERROR("IOS_ADAPTER", "PutPacket: Packet #%llu REJECTED - size %u exceeds MTU 1464 bytes (oversized packet from server)", 
                  put_count, size);
        // Return true to avoid triggering pa_fail and crashing the session
        // The packet is dropped but the VPN stays alive
        return true;
    }
    
    // === VirtualTap L2→L3 Translation ===
    // Convert Ethernet frame to IP packet before queuing
    // iOS NEPacketTunnelProvider expects pure IP packets (L3), not Ethernet (L2)
    uint8_t ip_packet_buf[IOS_MAX_PACKET_SIZE];
    int32_t ip_len = virtual_tap_ethernet_to_ip(
        ctx->translator,
        (const uint8_t*)data,
        size,
        ip_packet_buf,
        sizeof(ip_packet_buf)
    );
    
    if (ip_len < 0) {
        LOG_ERROR("IOS_ADAPTER", "PutPacket: VirtualTap translation failed for packet #%llu (size=%u, error=%d)", 
                  put_count, size, ip_len);
        // Return true to prevent session crash - drop packet but keep VPN alive
        return true;
    }
    
    if (ip_len == 0) {
        // ARP packet handled internally by VirtualTap - this is NORMAL!
        ctx->arp_packets_handled++;
        if (ctx->arp_packets_handled % 10 == 1) {
            LOG_INFO("IOS_ADAPTER", "PutPacket: ARP #%llu handled by VirtualTap (total: %llu)", put_count, ctx->arp_packets_handled);
        }
        
        // Check if VirtualTap learned an IP from DHCP
        uint32_t learned_ip = virtual_tap_get_learned_ip(ctx->translator);
        if (learned_ip != 0 && learned_ip != ctx->dhcp_state.client_ip) {
            ctx->dhcp_state.client_ip = learned_ip;
            ctx->dhcp_state.valid = true;
            LOG_INFO("IOS_ADAPTER", "PutPacket: VirtualTap learned IP from DHCP: %d.%d.%d.%d",
                    (learned_ip >> 24) & 0xFF, (learned_ip >> 16) & 0xFF,
                    (learned_ip >> 8) & 0xFF, learned_ip & 0xFF);
        }
        
        // Check if VirtualTap generated an ARP reply to send back to server
        // ARP replies go back via GetNextPacket (iOS→Server direction)
        while (virtual_tap_has_pending_arp_reply(ctx->translator)) {
            uint8_t arp_reply_buf[IOS_MAX_PACKET_SIZE];
            int32_t arp_len = virtual_tap_pop_arp_reply(
                ctx->translator,
                arp_reply_buf,
                sizeof(arp_reply_buf)
            );
            
            if (arp_len > 0) {
                // Enqueue ARP reply in incoming_queue (will be sent to server via GetNextPacket)
                int ret = packet_queue_enqueue(ctx->incoming_queue, arp_reply_buf, arp_len, false);
                
                if (ret == 0) {
                    ctx->arp_replies_sent++;
                    LOG_INFO("IOS_ADAPTER", "PutPacket: ARP REPLY #%llu queued for server (%d bytes, queue→GetNextPacket)", 
                             ctx->arp_replies_sent, arp_len);
                } else {
                    LOG_ERROR("IOS_ADAPTER", "PutPacket: Incoming queue full, ARP reply dropped!");
                }
            } else if (arp_len < 0) {
                LOG_ERROR("IOS_ADAPTER", "PutPacket: pop_arp_reply failed (error=%d)", arp_len);
                break;
            }
        }
        
        return true; // Success - ARP handled transparently
    }
    
    // Successfully translated Ethernet→IP
    ctx->l2_to_l3_translated++;
    // Only log translation every 50000 packets (reduced from 10000)
    if (ctx->l2_to_l3_translated % LOG_SAMPLE_RATE == 0) {
        LOG_INFO("IOS_ADAPTER", "L2→L3: %llu pkts", ctx->l2_to_l3_translated);
    }
    
    // Check if this is a DHCP packet - DON'T enqueue, handle via state machine
    if (ip_len >= 20) {
        const uint8_t* ip_hdr = ip_packet_buf;
        
        // Get IP header length (IHL field is in lower 4 bits of first byte, in 4-byte units)
        uint8_t ip_hdr_len = (ip_hdr[0] & 0x0F) * 4;
        if (ip_hdr_len < 20 || ip_hdr_len > 60) {
            LOG_ERROR("IOS_ADAPTER", "PutPacket: Invalid IP header length: %u bytes", ip_hdr_len);
            ip_hdr_len = 20; // Fallback to minimum
        }
        
        uint8_t protocol = ip_hdr[9];
        
        // Protocol logging DISABLED (only enable for DHCP debugging)
        #ifdef DEBUG_DHCP_PROTOCOL
        if (ip_len >= 28) {
            LOG_INFO("IOS_ADAPTER", "PutPacket: IP protocol=%u (17=UDP), ip_hdr_len=%u, ip_len=%d",
                     protocol, ip_hdr_len, ip_len);
        }
        #endif
        
        // UDP (DHCP)
        if (protocol == 17 && ip_len >= (ip_hdr_len + 8)) {
            const uint8_t* udp_hdr = ip_hdr + ip_hdr_len;  // Use actual IP header length!
            uint16_t src_port = (udp_hdr[0] << 8) | udp_hdr[1];
            uint16_t dst_port = (udp_hdr[2] << 8) | udp_hdr[3];
            uint16_t udp_len = (udp_hdr[4] << 8) | udp_hdr[5];
            
            // UDP port logging DISABLED (only for DHCP debugging)
            #ifdef DEBUG_DHCP_PROTOCOL
            LOG_INFO("IOS_ADAPTER", "PutPacket: UDP packet: %u→%u, udp_len=%u, ip_len=%d", 
                     src_port, dst_port, udp_len, ip_len);
            #endif
            
            // DHCP server→client (67→68)
            // UDP length includes 8-byte header, so payload = udp_len - 8
            // DHCP minimum is 236 bytes payload (but many servers send less with minimal options)
            // Accept any DHCP packet (port check is sufficient)
            uint16_t udp_payload_len = (udp_len > 8) ? (udp_len - 8) : 0;
            
            if (src_port == 67 && dst_port == 68) {
                // DHCP packet detected - keep main message, reduce verbose details
                LOG_INFO("IOS_ADAPTER", "PutPacket: DHCP packet detected (UDP %u→%u, payload=%u bytes)", 
                         src_port, dst_port, udp_payload_len);
                
                // CRITICAL: Use original L2 Ethernet packet for DHCP parsing
                // parse_dhcp_packet expects full Ethernet frame (not just IP)
                
                // Parse DHCP packet to extract configuration and update state
                pthread_mutex_lock(&ctx->dhcp_mutex);
                bool parsed = parse_dhcp_packet(data, size, &ctx->dhcp_state);  // Use original Ethernet frame
                pthread_mutex_unlock(&ctx->dhcp_mutex);
                
                if (parsed) {
                    uint32_t your_ip = ctx->dhcp_state.client_ip;
                    
#ifdef DEBUG_DHCP_VERBOSE
                    LOG_INFO("IOS_ADAPTER", "PutPacket: DHCP parsed: offer_received=%d request_sent=%d valid=%d",
                             ctx->dhcp_state.offer_received, ctx->dhcp_state.request_sent, ctx->dhcp_state.valid);
                    LOG_INFO("IOS_ADAPTER", "  Client IP: %u.%u.%u.%u",
                             (your_ip >> 24) & 0xFF, (your_ip >> 16) & 0xFF,
                             (your_ip >> 8) & 0xFF, your_ip & 0xFF);
#endif
                    
                    if (ctx->dhcp_state.valid) {
                        // DHCP ACK received - VirtualTap automatically learns the IP from DHCP packets
                        // Verify the learned IP matches what we parsed
                        uint32_t learned_ip = virtual_tap_get_learned_ip(ctx->translator);
                        
                        LOG_INFO("IOS_ADAPTER", "PutPacket: DHCP ACK - configuration obtained:");
                        LOG_INFO("IOS_ADAPTER", "  IP: %u.%u.%u.%u, Mask: %u.%u.%u.%u, GW: %u.%u.%u.%u",
                                 (your_ip >> 24) & 0xFF, (your_ip >> 16) & 0xFF, 
                                 (your_ip >> 8) & 0xFF, your_ip & 0xFF,
                                 (ctx->dhcp_state.subnet_mask >> 24) & 0xFF, 
                                 (ctx->dhcp_state.subnet_mask >> 16) & 0xFF,
                                 (ctx->dhcp_state.subnet_mask >> 8) & 0xFF, 
                                 ctx->dhcp_state.subnet_mask & 0xFF,
                                 (ctx->dhcp_state.gateway >> 24) & 0xFF, 
                                 (ctx->dhcp_state.gateway >> 16) & 0xFF,
                                 (ctx->dhcp_state.gateway >> 8) & 0xFF, 
                                 ctx->dhcp_state.gateway & 0xFF);
                        
                        // 🔔 EVENT: Notify bridge that DHCP is complete (event-driven, no polling!)
                        extern void vpn_wrapper_notify_dhcp_complete(void);
                        vpn_wrapper_notify_dhcp_complete();
                        LOG_INFO("IOS_ADAPTER", "DHCP completion event sent to bridge!");
                    }
                } else {
                    LOG_ERROR("IOS_ADAPTER", "PutPacket: Failed to parse DHCP packet (size=%u, udp_payload=%u)",
                             size, udp_payload_len);
                    // Log first 64 bytes of packet for debugging
                    const uint8_t* pkt_bytes = (const uint8_t*)data;
                    if (size >= 64) {
                        LOG_ERROR("IOS_ADAPTER", "Packet header: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x...",
                                 pkt_bytes[0], pkt_bytes[1], pkt_bytes[2], pkt_bytes[3], pkt_bytes[4], pkt_bytes[5], pkt_bytes[6], pkt_bytes[7],
                                 pkt_bytes[8], pkt_bytes[9], pkt_bytes[10], pkt_bytes[11], pkt_bytes[12], pkt_bytes[13], pkt_bytes[14], pkt_bytes[15]);
                    }
                }
                
                // CRITICAL: Do NOT enqueue DHCP packets - they're handled by state machine in GetNextPacket
                LOG_INFO("IOS_ADAPTER", "PutPacket: DHCP packet handled by state machine, not enqueued");
                return true;  // Success, but don't enqueue
            }
        }
    }
    
    // BATCH DELIVERY: Accumulate packets and deliver in batches to minimize Swift callbacks
    if (ctx->batch_callback) {
        // PERFORMANCE LOGGING: Track throughput every 2 seconds
        #ifdef PERFORMANCE_DEBUG
        {
            uint64_t now = Tick64();
            uint64_t last_time = atomic_load(&g_last_stats_time);
            if (last_time == 0 || (now - last_time) >= 2000) {  // Every 2 seconds
                uint64_t curr_rx = atomic_load(&g_total_bytes_rx);
                uint64_t curr_tx = atomic_load(&g_total_bytes_tx);
                uint64_t last_rx = atomic_load(&g_last_rx_bytes);
                uint64_t last_tx = atomic_load(&g_last_tx_bytes);
                uint64_t batch_count = atomic_load(&g_batch_callback_count);
                uint64_t batch_pkts = atomic_load(&g_batch_total_packets);
                uint64_t getpkt = atomic_load(&g_getpacket_calls);
                uint64_t putpkt = atomic_load(&g_putpacket_calls);
                
                if (last_time > 0) {
                    double elapsed = (now - last_time) / 1000.0;  // seconds
                    double rx_mbps = ((curr_rx - last_rx) * 8.0) / (elapsed * 1000000.0);
                    double tx_mbps = ((curr_tx - last_tx) * 8.0) / (elapsed * 1000000.0);
                    double avg_batch = batch_count > 0 ? (double)batch_pkts / batch_count : 0;
                    
                    PERF_LOG("📊 THROUGHPUT: RX=%.2f Mbps TX=%.2f Mbps | Batch: %llu calls, %.1f avg pkts/batch | GetPkt: %llu PutPkt: %llu",
                             rx_mbps, tx_mbps, batch_count, avg_batch, getpkt, putpkt);
                }
                
                atomic_store(&g_last_stats_time, now);
                atomic_store(&g_last_rx_bytes, curr_rx);
                atomic_store(&g_last_tx_bytes, curr_tx);
                atomic_store(&g_batch_callback_count, 0);
                atomic_store(&g_batch_total_packets, 0);
                atomic_store(&g_getpacket_calls, 0);
                atomic_store(&g_putpacket_calls, 0);
            }
        }
        #endif
        
        // OPTIMIZED: Use pre-allocated buffer pool instead of malloc (eliminates allocation overhead)
        uint32_t buffer_idx = ctx->pending_count;
        
        // Safety check: if batch is somehow full, flush first (shouldn't happen with time-based flush)
        if (buffer_idx >= 64) {
            LOG_WARN("IOS_ADAPTER", "Batch overflow prevented - forcing flush");
            ctx->batch_callback((const uint8_t**)ctx->pending_packets, ctx->pending_lengths, 
                               ctx->pending_count, ctx->callback_context);
            for (uint32_t i = 0; i < ctx->pending_count; i++) {
                ctx->batch_buffer_used[i] = false;
            }
            ctx->pending_count = 0;
            ctx->last_flush_time = Tick64();
            buffer_idx = 0;
        }
        
        if (ip_len > IOS_MAX_PACKET_SIZE) {
            LOG_ERROR("IOS_ADAPTER", "PutPacket: Packet too large (%u > %u)", ip_len, IOS_MAX_PACKET_SIZE);
            return false;
        }
        
        // Copy packet to pre-allocated buffer (zero malloc overhead!)
        memcpy(ctx->batch_buffer_pool[buffer_idx], ip_packet_buf, ip_len);
        ctx->batch_buffer_used[buffer_idx] = true;
        
        // Add to batch (pointer to pre-allocated buffer)
        ctx->pending_packets[ctx->pending_count] = ctx->batch_buffer_pool[buffer_idx];
        ctx->pending_lengths[ctx->pending_count] = ip_len;
        ctx->pending_count++;
        
        // BATCH DELIVERY STRATEGY (2024-12 v4 - AGGRESSIVE FLUSH):
        // 
        // ANALYSIS: Holding packets longer HURTS throughput because:
        // - TCP sender waits for ACKs before sending more
        // - ACKs depend on us delivering data to iOS so it can acknowledge
        // - Holding data = delayed ACKs = TCP window stall
        //
        // STRATEGY v7: Balance batch size vs latency for 2MB buffer
        // 
        // LESSON LEARNED:
        //   - v5 (32 packets threshold) was TOO AGGRESSIVE for 2MB buffer
        //   - With smaller buffer, packets arrive in smaller bursts
        //   - Holding for 32 packets caused excessive delays
        //
        // NEW APPROACH: 8 packets OR 1ms timeout
        //   - 8 packets still amortizes callback overhead
        //   - 1ms timeout ensures ACKs aren't delayed
        //   - Works well with 2MB buffer's smaller bursts
        //
        uint64_t now = Tick64();
        uint64_t time_since_last_flush = now - ctx->last_flush_time;
        
        // Flush if: 8+ packets (balance overhead vs latency) OR 1ms elapsed
        if (ctx->pending_count >= 8 || (ctx->pending_count > 0 && time_since_last_flush >= 1)) {
            atomic_fetch_add(&g_batch_callback_count, 1);
            atomic_fetch_add(&g_batch_total_packets, ctx->pending_count);
            
            ctx->batch_callback((const uint8_t**)ctx->pending_packets, ctx->pending_lengths, 
                               ctx->pending_count, ctx->callback_context);
            
            for (uint32_t i = 0; i < ctx->pending_count; i++) {
                ctx->batch_buffer_used[i] = false;
            }
            ctx->pending_count = 0;
            ctx->last_flush_time = now;
        }
        
        return true;  // Return immediately - PutPacket never blocks!
    } else if (ctx->packet_callback) {
        // Fallback: single packet callback (SLOW but backwards compatible)
        LOG_WARN("IOS_ADAPTER", "Using SINGLE-PACKET mode (SLOW! Use batch callback instead)");
        ctx->packet_callback(ip_packet_buf, ip_len, ctx->callback_context);
        return true;
    } else {
        LOG_ERROR("IOS_ADAPTER", "PutPacket: No callback registered! Packet dropped");
        return false;
    }
    
    return true;
}

/**
 * Free iOS adapter
 */
static void IosAdapterFree(SESSION *s) {
    PACKET_ADAPTER *pa = s->PacketAdapter;
    if (!s || !pa) return;
    
    printf("[IosAdapterFree] Freeing iOS adapter\n");
    
    IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)pa->Param;
    if (ctx) {
        ctx->initialized = false;
        
        // No async thread to clean up
        
        // Print statistics
        printf("[IosAdapterFree] Statistics:\n");
        printf("[IosAdapterFree]   RX: %llu packets (%llu bytes)\n", ctx->packets_received, ctx->bytes_received);
        printf("[IosAdapterFree]   TX: %llu packets (%llu bytes)\n", ctx->packets_sent, ctx->bytes_sent);
        printf("[IosAdapterFree]   Drops: %llu in, %llu out\n", ctx->queue_drops_in, ctx->queue_drops_out);
        printf("[IosAdapterFree]   VirtualTap L2→L3: %llu, L3→L2: %llu, ARP: %llu\n",
               ctx->l2_to_l3_translated, ctx->l3_to_l2_translated, ctx->arp_packets_handled);
        
        // Print packet pool statistics
        if (ctx->packet_pool) {
            printf("[IosAdapterFree]   Packet Pool: acquired=%llu released=%llu failed=%llu in_use=%u\n",
                   ctx->packet_pool->acquire_count, ctx->packet_pool->release_count,
                   ctx->packet_pool->acquire_failed, ctx->packet_pool->buffers_in_use);
        }
        
        // Print batch dequeue statistics
        printf("[IosAdapterFree]   Batch Dequeue: total_batches=%llu (avg ~%llu packets/batch)\n",
               ctx->batch_dequeue_count,
               ctx->batch_dequeue_count > 0 ? (ctx->packets_received + ctx->packets_sent) / ctx->batch_dequeue_count : 0);
        printf("[IosAdapterFree]   LOCK-FREE: Zero lock overhead (atomic CAS operations only)\n");
        printf("[IosAdapterFree]   ⚡ Theoretical max: ~150-200 Mbps (native CLI performance)\n");
        
        // NOTE: pending_packets[] point to batch_buffer_pool[] which is pre-allocated
        // inside the struct - no free() needed (and would crash if called!)
        // Just reset the pointers and count
        if (ctx->pending_count > 0) {
            printf("[IosAdapterFree] Clearing %u pending batch packets (pre-allocated pool, no free needed)\n", ctx->pending_count);
            for (uint32_t i = 0; i < ctx->pending_count; i++) {
                ctx->pending_packets[i] = NULL;  // Just clear pointer, don't free!
                ctx->batch_buffer_used[i] = false;
            }
            ctx->pending_count = 0;
        }
        
        // Release resources
        if (ctx->translator) {
            virtual_tap_destroy(ctx->translator);
            ctx->translator = NULL;
        }
        
        if (ctx->cancel) {
            ReleaseCancel(ctx->cancel);
        }
        
        if (ctx->incoming_queue) {
            packet_queue_destroy(ctx->incoming_queue);
        }
        
        if (ctx->outgoing_queue) {
            packet_queue_destroy(ctx->outgoing_queue);
        }
        
        if (ctx->packet_pool) {
            packet_pool_destroy(ctx->packet_pool);
        }
        
        // Destroy DHCP mutex
        pthread_mutex_destroy(&ctx->dhcp_mutex);
        
        // Clear global context
        if (global_ios_adapter_ctx == ctx) {
            global_ios_adapter_ctx = NULL;
        }
        
        free(ctx);
    }
    
    Free(pa);
    printf("[IosAdapterFree] ✓ iOS adapter freed\n");
}

// ============================================================================
// Public Constructor
// ============================================================================

/**
 * Create new iOS packet adapter
 * Called by zig_packet_adapter.c on iOS builds
 */
PACKET_ADAPTER* NewIosPacketAdapter(void) {
    LOG_INFO("IOS_ADAPTER", "Creating iOS Network Extension packet adapter");
    
    PACKET_ADAPTER* pa = ZeroMalloc(sizeof(PACKET_ADAPTER));
    if (!pa) {
        LOG_ERROR("IOS_ADAPTER", "Failed to allocate PACKET_ADAPTER");
        return NULL;
    }
    
    // Allocate and initialize context IMMEDIATELY (don't wait for Init callback)
    IOS_ADAPTER_CONTEXT* ctx = (IOS_ADAPTER_CONTEXT*)calloc(1, sizeof(IOS_ADAPTER_CONTEXT));
    if (!ctx) {
        LOG_ERROR("IOS_ADAPTER", "Failed to allocate adapter context");
        Free(pa);
        return NULL;
    }
    
    // Create packet queues now (not in Init callback)
    ctx->cancel = NewCancel();
    ctx->incoming_queue = packet_queue_create();
    ctx->outgoing_queue = packet_queue_create();
    ctx->packet_pool = packet_pool_create();  // Create packet buffer pool
    
    // Initialize batch caches
    ctx->outgoing_batch_count = 0;
    ctx->outgoing_batch_index = 0;
    ctx->incoming_batch_count = 0;
    ctx->incoming_batch_index = 0;
    ctx->batch_dequeue_count = 0;
    
    // Initialize pre-allocated batch buffer pool
    memset(ctx->batch_buffer_used, 0, sizeof(ctx->batch_buffer_used));
    ctx->pending_count = 0;
    ctx->last_flush_time = 0;
    
    // No async thread needed - deliver immediately to iOS packetFlow
    
    pthread_mutex_init(&ctx->dhcp_mutex, NULL);
    memset(&ctx->dhcp_state, 0, sizeof(DHCPState));
    
    if (!ctx->incoming_queue || !ctx->outgoing_queue || !ctx->packet_pool || !ctx->cancel) {
        LOG_ERROR("IOS_ADAPTER", "Failed to create packet queues, pool, or cancel handle");
        if (ctx->incoming_queue) packet_queue_destroy(ctx->incoming_queue);
        if (ctx->outgoing_queue) packet_queue_destroy(ctx->outgoing_queue);
        if (ctx->packet_pool) packet_pool_destroy(ctx->packet_pool);
        if (ctx->cancel) ReleaseCancel(ctx->cancel);
        pthread_mutex_destroy(&ctx->dhcp_mutex);
        free(ctx);
        Free(pa);
        return NULL;
    }
    
    ctx->initialized = true;
    global_ios_adapter_ctx = ctx;
    
    // Generate and store MAC address for VirtualTap translator
    uint8_t our_mac[6];
    our_mac[0] = 0x02; // Locally administered unicast
    srand((unsigned int)time(NULL));
    for (int i = 1; i < 6; i++) {
        our_mac[i] = (uint8_t)(rand() % 256);
    }
    memcpy(ctx->dhcp_state.client_mac, our_mac, 6);
    
    // Initialize VirtualTap L2↔L3 translator
    VirtualTapConfig vtap_config = {
        .our_mac = {our_mac[0], our_mac[1], our_mac[2], our_mac[3], our_mac[4], our_mac[5]},
        .our_ip = 0,  // Will be set by DHCP
        .gateway_ip = 0,  // Will be learned
        .gateway_mac = {0, 0, 0, 0, 0, 0},  // Will be learned
        .handle_arp = true,
        .learn_ip = true,
        .learn_gateway_mac = true,
        .verbose = true,  // Enable for DHCP debugging
    };
    ctx->translator = virtual_tap_create(&vtap_config);
    if (!ctx->translator) {
        LOG_ERROR("IOS_ADAPTER", "Failed to create VirtualTap translator");
        if (ctx->incoming_queue) packet_queue_destroy(ctx->incoming_queue);
        if (ctx->outgoing_queue) packet_queue_destroy(ctx->outgoing_queue);
        if (ctx->cancel) ReleaseCancel(ctx->cancel);
        pthread_mutex_destroy(&ctx->dhcp_mutex);
        free(ctx);
        Free(pa);
        return NULL;
    }
    
    LOG_INFO("IOS_ADAPTER", "VirtualTap translator initialized (MAC=%02X:%02X:%02X:%02X:%02X:%02X)",
             our_mac[0], our_mac[1], our_mac[2], our_mac[3], our_mac[4], our_mac[5]);
    
    // Set callbacks
    pa->Init = IosAdapterInit;
    pa->GetCancel = IosAdapterGetCancel;
    pa->GetNextPacket = IosAdapterGetNextPacket;
    pa->PutPacket = IosAdapterPutPacket;
    pa->Free = IosAdapterFree;
    pa->Param = ctx;  // Context is ready NOW
    
    // Use VLAN adapter ID (required by server for some protocols)
    pa->Id = PACKET_ADAPTER_ID_VLAN_WIN32;
    
    LOG_INFO("IOS_ADAPTER", "✓ iOS adapter initialized IMMEDIATELY");
    LOG_INFO("IOS_ADAPTER", "  - Incoming queue: %d packets capacity", MAX_PACKET_QUEUE_SIZE);
    LOG_INFO("IOS_ADAPTER", "  - Outgoing queue: %d packets capacity", MAX_PACKET_QUEUE_SIZE);
    
    // NOTE: Do NOT send DHCP DISCOVER here!
    // SoftEther VPN protocol handles IP assignment automatically after session authentication.
    // Sending DHCP before the session is established causes the server to ignore it.
    // The server will push IP configuration once the secure session is authenticated.
    
    printf("[NewIosPacketAdapter] ✓ iOS packet adapter created\n");
    
    return pa;
}

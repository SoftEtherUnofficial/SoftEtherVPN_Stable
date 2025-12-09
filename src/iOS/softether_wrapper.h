/*
 * SoftEther VPN - Swift Bridge Layer
 * 
 * This is a simplified C interface layer that bridges between
 * Swift/iOS and the complex SoftEther VPN C codebase.
 * 
 * Purpose: Provide a clean, minimal API that hides the complexity
 * of SoftEther's internal structures and functions from Swift.
 */

#ifndef SOFTETHER_WRAPPER_H
#define SOFTETHER_WRAPPER_H

#include <stdint.h>
#include <stddef.h>

// Forward declarations to avoid header conflicts
// We use uint32_t instead of BOOL to avoid bool/BOOL conflicts

/* bool is defined by Mayaqua/MayaType.h */

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================
 * Error Codes
 * ============================================ */
#define VPN_WRAPPER_SUCCESS              0
#define VPN_WRAPPER_ERROR_INIT_FAILED    (-1)
#define VPN_WRAPPER_ERROR_INVALID_PARAM  (-2)
#define VPN_WRAPPER_ERROR_ALLOC_FAILED   (-3)
#define VPN_WRAPPER_ERROR_CONNECT_FAILED (-4)
#define VPN_WRAPPER_ERROR_AUTH_FAILED    (-5)
#define VPN_WRAPPER_ERROR_NOT_CONNECTED  (-6)
#define VPN_WRAPPER_ERROR_ALREADY_INIT   (-7)
#define VPN_WRAPPER_ERROR_NOT_INIT       (-8)
#define VPN_WRAPPER_ERROR_INVALID_STATE  (-9)

// IP version modes
#define VPN_IP_VERSION_AUTO  0
#define VPN_IP_VERSION_IPV4  1
#define VPN_IP_VERSION_IPV6  2
#define VPN_IP_VERSION_DUAL  3

/* ============================================
 * Connection Status
 * ============================================ */

// Forward declaration
typedef struct VpnWrapperClient VpnWrapperClient;

typedef enum {
    VPN_STATUS_DISCONNECTED = 0,
    VPN_STATUS_CONNECTING   = 1,
    VPN_STATUS_CONNECTED    = 2,
    VPN_STATUS_ERROR        = 3
} VpnWrapperStatus;

/**
 * Status change callback function type.
 * Called when the VPN connection status changes.
 * 
 * @param client   The client that changed status
 * @param status   New status
 * @param context  User-provided context pointer
 */
typedef void (*VpnWrapperStatusCallback)(
    VpnWrapperClient* client,
    VpnWrapperStatus status,
    void* context
);

/* ============================================
 * Opaque Types
 * ============================================ */

// Opaque handle to the VPN client (already declared above)

/* ============================================
 * Library Initialization
 * ============================================ */

/**
 * Initialize the SoftEther library.
 * Must be called once before any other functions.
 * 
 * @param debug Enable debug logging (0 = FALSE, 1 = TRUE)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_init(uint32_t debug);

/**
 * Cleanup and free all SoftEther library resources.
 * Should be called once at program exit.
 */
void vpn_wrapper_cleanup(void);

/**
 * Check if the library is initialized.
 * @return 1 if initialized, 0 otherwise
 */
uint32_t vpn_wrapper_is_initialized(void);

/* ============================================
 * Client Management
 * ============================================ */

/**
 * Create a new VPN client instance.
 * 
 * @return VpnWrapperClient handle on success, NULL on failure
 */
VpnWrapperClient* vpn_wrapper_create_client(void);

/**
 * Free a VPN client instance and release all resources.
 * 
 * @param client Client handle to free
 */
void vpn_wrapper_free_client(VpnWrapperClient* client);

/* ============================================
 * Helper Functions for Swift (OpaquePointer casting)
 * ============================================ */

/**
 * Cast OpaquePointer to VpnWrapperClient* (mutable).
 * Required for Swift since VpnWrapperClient is an opaque type.
 */
VpnWrapperClient* vpn_wrapper_cast_handle(void* opaque);

/**
 * Cast OpaquePointer to const VpnWrapperClient* (immutable).
 * Required for Swift since VpnWrapperClient is an opaque type.
 */
const VpnWrapperClient* vpn_wrapper_cast_handle_const(const void* opaque);

/* ============================================
 * Connection Configuration
 * ============================================ */

/**
 * Configure connection parameters.
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client     Client handle
 * @param hostname   VPN server hostname or IP
 * @param port       VPN server port (usually 443 or 992)
 * @param hub_name   Virtual HUB name
 * @param username   Username for authentication
 * @param password   Password for authentication
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_configure(
    VpnWrapperClient* client,
    const char* hostname,
    uint16_t port,
    const char* hub_name,
    const char* username,
    const char* password
);

/**
 * Configure connection parameters with pre-hashed password.
 * Must be called before vpn_wrapper_connect().
 * 
 * NOTE: SoftEther uses SHA-0 (not SHA-1) for password hashing!
 * Hash format: SHA-0(password + UPPERCASE(username))
 * The hash should be base64-encoded when passed to this function.
 * 
 * @param client        Client handle
 * @param hostname      VPN server hostname or IP
 * @param port          VPN server port (usually 443 or 992)
 * @param hub_name      Virtual HUB name
 * @param username      Username for authentication
 * @param password_hash Pre-hashed password (base64-encoded SHA-0, 20 bytes)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_configure_with_hash(
    VpnWrapperClient* client,
    const char* hostname,
    uint16_t port,
    const char* hub_name,
    const char* username,
    const char* password_hash
);

/* ============================================
 * Connection Operations
 * ============================================ */

/**
 * Establish VPN connection.
 * This is a blocking call that may take several seconds.
 * 
 * @param client Client handle
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_connect(VpnWrapperClient* client);

/**
 * Disconnect from VPN server.
 * 
 * @param client Client handle
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_disconnect(VpnWrapperClient* client);

/**
 * Get current connection status.
 * 
 * @param client Client handle
 * @return Current status enum
 */
VpnWrapperStatus vpn_wrapper_get_status(const VpnWrapperClient* client);

/**
 * Event-driven notification: Protocol layer reports connection established.
 * Called internally by Protocol.c when CLIENT_STATUS_ESTABLISHED is set.
 * This triggers the status callback immediately (no polling needed).
 */
void vpn_wrapper_notify_connection_established(void);

/**
 * Event-driven notification: iOS adapter reports DHCP complete.
 * Called internally by packet_adapter_ios.c when DHCP ACK is received.
 * This triggers the status callback to notify Swift that network config is ready (no polling needed).
 */
void vpn_wrapper_notify_dhcp_complete(void);

/**
 * Register a callback to be notified of status changes.
 * The callback will be invoked whenever the connection status changes.
 * Thread-safe: callback may be called from any thread.
 * 
 * @param client   Client handle
 * @param callback Callback function pointer (NULL to unregister)
 * @param context  User-provided context pointer (passed to callback)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_set_status_callback(
    VpnWrapperClient* client,
    VpnWrapperStatusCallback callback,
    void* context
);

/* ============================================
 * Connection Information
 * ============================================ */

/**
 * DHCP information structure
 */
typedef struct {
    uint32_t client_ip;       // Assigned IP address (network byte order)
    uint32_t subnet_mask;     // Subnet mask (network byte order)
    uint32_t gateway;         // Default gateway (network byte order)
    uint32_t dns_server1;     // Primary DNS server (network byte order)
    uint32_t dns_server2;     // Secondary DNS server (network byte order)
    uint32_t dhcp_server;     // DHCP server address (network byte order)
    uint32_t lease_time;      // Lease time in seconds
    char domain_name[256];    // Domain name
    uint32_t valid;           // Whether DHCP info is valid (0 = FALSE, 1 = TRUE)
} VpnWrapperDhcpInfo;

/**
 * Get connection information.
 * All out-parameters can be NULL if not needed.
 * 
 * @param client          Client handle
 * @param bytes_sent      OUT: Total bytes sent (can be NULL)
 * @param bytes_received  OUT: Total bytes received (can be NULL)
 * @param connected_time  OUT: Connection duration in seconds (can be NULL)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_get_connection_info(
    const VpnWrapperClient* client,
    uint64_t* bytes_sent,
    uint64_t* bytes_received,
    uint64_t* connected_time
);

/**
 * Get DHCP information from the VPN session.
 * 
 * @param client    Client handle
 * @param dhcp_info OUT: DHCP information structure to fill
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_get_dhcp_info(
    const VpnWrapperClient* client,
    VpnWrapperDhcpInfo* dhcp_info
);

/**
 * Get last error code from client.
 * 
 * @param client Client handle
 * @return Last error code
 */
uint32_t vpn_wrapper_get_last_error(const VpnWrapperClient* client);

/**
 * Get error message for an error code.
 * 
 * @param error_code Error code
 * @return Human-readable error message (static string, do not free)
 */
const char* vpn_wrapper_get_error_message(int error_code);

/* ============================================
 * Version Information
 * ============================================ */

/**
 * Get bridge layer version.
 * @return Version string (static, do not free)
 */
const char* vpn_wrapper_version(void);

/**
 * Get SoftEther library version.
 * @return Version string (static, do not free)
 */
const char* vpn_wrapper_softether_version(void);

/* ============================================
 * Utility Functions
 * ============================================ */

/**
 * Generate SoftEther password hash.
 * 
 * This computes: SHA-0(password + UPPERCASE(username))
 * The result is base64-encoded and suitable for use with
 * vpn_wrapper_configure_with_hash().
 * 
 * NOTE: Uses SHA-0 (not SHA-1) for compatibility with SoftEther protocol.
 * 
 * @param username    Username (will be uppercased internally)
 * @param password    Plain text password
 * @param output      Buffer to receive base64-encoded hash (min 32 bytes)
 * @param output_size Size of output buffer
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_generate_password_hash(
    const char* username,
    const char* password,
    char* output,
    size_t output_size
);

/* ============================================
 * Runtime Network Information
 * ============================================ */

/**
 * Get TUN device name (e.g., "utun6").
 * Returns dynamic information from active connection.
 * 
 * @param client      Client handle
 * @param output      Buffer to receive device name
 * @param output_size Size of output buffer (recommended: 64 bytes)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_get_device_name(
    const VpnWrapperClient* client,
    char* output,
    size_t output_size
);

/**
 * Get learned or configured IP address.
 * Returns the IP address learned from network traffic or configured via DHCP.
 * 
 * @param client    Client handle
 * @param ip        OUT: IP address (network byte order), 0 if not yet learned
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_get_learned_ip(
    const VpnWrapperClient* client,
    uint32_t* ip
);

/**
 * Get learned gateway MAC address.
 * Returns the gateway MAC address learned from ARP replies.
 * 
 * @param client     Client handle
 * @param mac        OUT: 6-byte MAC address buffer
 * @param has_mac    OUT: 1 if MAC was learned, 0 if not yet available
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_get_gateway_mac(
    const VpnWrapperClient* client,
    uint8_t* mac,
    uint32_t* has_mac
);

/* ============================================
 * IP Configuration
 * ============================================ */

/**
 * Set IP version mode (auto, IPv4, IPv6, or dual-stack).
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client      Client handle
 * @param ip_version  IP version mode (VPN_IP_VERSION_AUTO, IPV4, IPV6, or DUAL)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
/**
 * Set IP version preference for the connection.
 * Must be called before vpn_wrapper_connect().
 */
int vpn_wrapper_set_ip_version(VpnWrapperClient* client, int ip_version);

/**
 * Set maximum number of concurrent TCP connections (1-32).
 * Multiple connections improve throughput by parallelizing data transfer.
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client VPN client handle
 * @param max_connection Number of connections (1-32, default: 1)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_set_max_connection(VpnWrapperClient* client, uint32_t max_connection);

/**
 * Configure static IPv4 address (skip DHCP).
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client   Client handle
 * @param ip       IPv4 address string (e.g., "10.0.0.2")
 * @param netmask  IPv4 netmask string (e.g., "255.255.255.0"), can be NULL
 * @param gateway  IPv4 gateway string (e.g., "10.0.0.1"), can be NULL
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_set_static_ipv4(VpnWrapperClient* client, const char* ip, const char* netmask, const char* gateway);

/**
 * Configure static IPv6 address (skip DHCPv6).
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client      Client handle
 * @param ip          IPv6 address string (e.g., "2001:db8::1")
 * @param prefix_len  IPv6 prefix length (e.g., 64)
 * @param gateway     IPv6 gateway string (e.g., "fe80::1"), can be NULL
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_set_static_ipv6(VpnWrapperClient* client, const char* ip, uint8_t prefix_len, const char* gateway);

/**
 * Configure DNS servers (override DHCP).
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client       Client handle
 * @param dns_servers  Array of DNS server IP address strings
 * @param count        Number of DNS servers (max 8)
 * @return VPN_WRAPPER_SUCCESS on success, error code otherwise
 */
int vpn_wrapper_set_dns_servers(VpnWrapperClient* client, const char** dns_servers, int count);

/**
 * Enable/disable UDP acceleration for the VPN connection.
 * UDP acceleration is disabled by default for stability.
 * Must be called before vpn_wrapper_connect().
 * 
 * @param client           VPN client handle
 * @param enable_udp_accel 1 to enable UDP acceleration, 0 to disable (recommended)
 * @return VPN_WRAPPER_SUCCESS on success, error code on failure
 */
int vpn_wrapper_set_udp_acceleration(VpnWrapperClient* client, int enable_udp_accel);

/* ============================================
 * Reconnection Management
 * ============================================ */

/**
 * Enable automatic reconnection for a VPN client.
 * 
 * @param client       The VPN client
 * @param max_attempts Maximum reconnection attempts (0 = infinite)
 * @param min_backoff  Minimum backoff delay in seconds (default: 5)
 * @param max_backoff  Maximum backoff delay in seconds (default: 300)
 * @return 0 on success, -1 on error
 */
int vpn_wrapper_enable_reconnect(
    VpnWrapperClient* client,
    uint32_t max_attempts,
    uint32_t min_backoff,
    uint32_t max_backoff
);

/**
 * Disable automatic reconnection for a VPN client.
 * 
 * @param client The VPN client
 * @return 0 on success, -1 on error
 */
int vpn_wrapper_disable_reconnect(VpnWrapperClient* client);

/**
 * Get reconnection state and configuration.
 * 
 * @param client                The VPN client
 * @param enabled               Output: 1 if reconnect enabled, 0 if disabled
 * @param attempt               Output: Current attempt number
 * @param max_attempts          Output: Max attempts (0=infinite)
 * @param current_backoff       Output: Current backoff delay in seconds
 * @param next_retry_time       Output: When next retry should occur (ms since epoch)
 * @param consecutive_failures  Output: Count of consecutive failures
 * @param last_disconnect_time  Output: When connection was lost (ms since epoch)
 * @return 1 if should reconnect, 0 if should not reconnect, -1 on error
 */
int vpn_wrapper_get_reconnect_info(
    const VpnWrapperClient* client,
    uint8_t* enabled,
    uint32_t* attempt,
    uint32_t* max_attempts,
    uint32_t* current_backoff,
    uint64_t* next_retry_time,
    uint32_t* consecutive_failures,
    uint64_t* last_disconnect_time
);

/**
 * Mark a disconnect as user-requested (e.g., Ctrl+C).
 * This prevents automatic reconnection.
 * 
 * @param client The VPN client
 * @return 0 on success, -1 on error
 */
int vpn_wrapper_mark_user_disconnect(VpnWrapperClient* client);

/**
 * Calculate next backoff delay using exponential backoff algorithm.
 * Formula: delay = min(min_backoff * (2 ^ attempt), max_backoff)
 * 
 * @param client The VPN client
 * @return Calculated backoff delay in seconds
 */
uint32_t vpn_wrapper_calculate_backoff(const VpnWrapperClient* client);

/**
 * Reset reconnection state after successful connection.
 * 
 * @param client The VPN client
 * @return 0 on success, -1 on error
 */
int vpn_wrapper_reset_reconnect_state(VpnWrapperClient* client);

/* ============================================
 * Packet I/O for Mobile NEPacketTunnelProvider
 * ============================================ */

/**
 * Read a packet from the VPN session (for sending to TUN/PacketTunnel).
 * This extracts packets from the session's receive queue.
 * 
 * @param client     VPN client handle
 * @param buffer     Buffer to receive packet data
 * @param buffer_len Size of buffer in bytes
 * @param timeout_ms Timeout in milliseconds (0 = non-blocking)
 * @return Number of bytes read, 0 if no packet available, -1 on error
 */
int vpn_wrapper_read_packet(
    VpnWrapperClient* client,
    uint8_t* buffer,
    uint32_t buffer_len,
    uint32_t timeout_ms
);

/**
 * Write a packet to the VPN session (from TUN/PacketTunnel).
 * This injects packets into the session's send queue.
 * 
 * @param client   VPN client handle
 * @param data     Packet data to send
 * @param data_len Length of packet data in bytes
 * @return 0 on success, -1 on error
 */
int vpn_wrapper_write_packet(
    VpnWrapperClient* client,
    const uint8_t* data,
    uint32_t data_len
);

/**
 * EVENT-DRIVEN: Register callback for packet delivery (replaces polling + queue).
 * Swift registers a callback function once. When packets arrive from server,
 * C calls Swift directly - ZERO latency, NO queuing!
 * 
 * @param client   VPN client handle
 * @param callback Function pointer: void callback(const uint8_t* packet, uint32_t length, void* context)
 * @param context  Arbitrary context pointer passed to callback
 */
void vpn_wrapper_set_packet_callback(
    VpnWrapperClient* client,
    void (*callback)(const uint8_t*, uint32_t, void*),
    void* context
);

/**
 * EVENT-DRIVEN: Wait for packet availability (non-polling approach).
 * DEPRECATED: Use vpn_wrapper_set_packet_callback instead for true event-driven design.
 * Blocks until a packet is available or timeout expires.
 * 
 * @param client     VPN client handle
 * @param timeout_ms Timeout in milliseconds (0 = non-blocking check, UINT32_MAX = infinite)
 * @return 1 if packet available, 0 on timeout, -1 on error
 */
int vpn_wrapper_wait_for_packet(
    VpnWrapperClient* client,
    uint32_t timeout_ms
);

/**
 * Register callback for event-driven packet delivery (iOS adapter low-level API).
 * Called directly by Swift to register packet callback with iOS adapter layer.
 * 
 * @param callback C function pointer called with (data, length, context) when packets arrive
 * @param context User data pointer passed to callback (typically Swift class instance)
 */
void ios_adapter_set_packet_callback(void (*callback)(const uint8_t*, uint32_t, void*), void* context);

/**
 * Register BATCH callback for high-performance packet delivery.
 * Delivers multiple packets in a single callback to minimize context-switching overhead.
 * 
 * @param callback C function pointer called with (packets[], lengths[], count, context)
 * @param context User data pointer passed to callback
 */
void ios_adapter_set_batch_callback(void (*callback)(const uint8_t**, const uint32_t*, uint32_t, void*), void* context);

#ifdef __cplusplus
}
#endif

#endif /* SOFTETHER_WRAPPER_H */

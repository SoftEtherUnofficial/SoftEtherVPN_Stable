/*
 * iOS Compatibility Stubs
 * 
 * Provides stub implementations for Linux-only functions
 * that are referenced but not used in iOS client-only VPN mode.
 * 
 * NOTE: Unix function stubs REMOVED - now using real implementations from SoftEtherVPN/src/Mayaqua/Unix.c
 */

#ifdef UNIX_IOS

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

// Forward declare types to match NativeStack.h
typedef struct NATIVE_STACK NATIVE_STACK;
typedef struct CEDAR CEDAR;
typedef unsigned char UCHAR;

// NativeStack stubs (Linux iptables NAT routing - not used on iOS)
NATIVE_STACK *NewNativeStack(CEDAR *cedar, char *device_name, char *mac_address_seed) {
    (void)cedar; (void)device_name; (void)mac_address_seed;
    return NULL;
}

void FreeNativeStack(NATIVE_STACK *a) {
    (void)a;
}

bool NsIsMacAddressOnLocalhost(UCHAR *mac) {
    (void)mac;
    return false;
}

bool NsStartIpTablesTracking(NATIVE_STACK *a) {
    (void)a;
    return false;
}

// Console stubs (not used on iOS)
int getch(void) {
    return 0;
}

#endif // UNIX_IOS

/*
 * iOS Compatibility Header for net/if_arp.h
 * 
 * iOS doesn't have this header, but SoftEther's Mayaqua.h includes it.
 * This provides minimal ARP definitions for compilation compatibility.
 * These are not used in iOS client-only VPN mode.
 */

#ifndef _NET_IF_ARP_H_
#define _NET_IF_ARP_H_

#ifdef UNIX_IOS

// Ethernet hardware type
#ifndef ARPHRD_ETHER
#define ARPHRD_ETHER 1
#endif

// ARP protocol opcodes
#ifndef ARPOP_REQUEST
#define ARPOP_REQUEST 1
#endif

#ifndef ARPOP_REPLY
#define ARPOP_REPLY 2
#endif

// Minimal arphdr structure (not actually used on iOS)
struct arphdr {
    unsigned short ar_hrd;   // Hardware type
    unsigned short ar_pro;   // Protocol type
    unsigned char ar_hln;    // Hardware address length
    unsigned char ar_pln;    // Protocol address length
    unsigned short ar_op;    // Operation
};

#endif // UNIX_IOS

#endif // _NET_IF_ARP_H_

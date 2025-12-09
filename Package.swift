// swift-tools-version: 5.9
// SoftEtherVPN iOS Client Library
// Fork: https://github.com/SoftEtherUnofficial/SoftEtherVPN_Stable

import PackageDescription

let package = Package(
    name: "SoftEtherVPN",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "CSoftEther", targets: ["CSoftEther"])
    ],
    dependencies: [
        .package(url: "https://github.com/krzyzanowskim/OpenSSL.git", from: "3.3.2000")
    ],
    targets: [
        .target(
            name: "CSoftEther",
            dependencies: [
                .product(name: "OpenSSL", package: "OpenSSL")
            ],
            path: "src",
            exclude: [
                // Exclude non-iOS directories
                "bin", "BuildFiles", "hamcorebuilder", "Neo", "Neo6", "PenCore", "See", "SeeDll",
                "SeLow", "VGate", "Wfp", "vpn16", "vpnbrand", "vpnbridge", "vpnclient", "vpncmd",
                "vpncmdsys", "vpncmgr", "vpndrvinst", "vpninstall", "vpnserver", "vpnsetup",
                "vpnsmgr", "vpnweb", "Ham",
                // Exclude Windows-only files  
                "Cedar/WinUi.c", "Cedar/WinUi.h",
                "Cedar/CM.c", "Cedar/CMInner.h",
                "Cedar/SM.c", "Cedar/SMInner.h",
                "Cedar/NM.c", "Cedar/NM.h",
                "Cedar/EM.c", "Cedar/EMInner.h",
                "Cedar/UT.c", "Cedar/UT.h",
                "Cedar/SW.c", "Cedar/SW.h",
                "Cedar/AzureServer.c",
                "Cedar/EtherLog.c",
                "Cedar/NativeStack.c",
                "Cedar/VG.c",
                "Mayaqua/Microsoft.c",
                "Mayaqua/Win32.c",
                // Exclude text/doc files
                "BUILD_UNIX.TXT", "BUILD_WINDOWS.TXT", "LICENSE.TXT", "README.TXT",
                "THIRD_PARTY.TXT", "WARNING.TXT", "ChangeLog.txt", "CurrentBuild.txt",
                "SEVPN.sln", "configure", "makefiles", "GlobalConst.h", "BuildAll.cmd"
            ],
            sources: [
                // === iOS-specific wrapper/bridge code ===
                "iOS/softether_wrapper.c",
                "iOS/client_wrapper.c",
                "iOS/vpn_logging.c",
                "iOS/security_utils.c",
                "iOS/swift_packet_bridge.c",
                "iOS/ios_stubs.c",
                "iOS/adapters/packet_adapter_ios.c",
                
                // === VirtualTap (L2/L3 translation) ===
                "iOS/VirtualTap/virtual_tap.c",
                "iOS/VirtualTap/translator.c",
                "iOS/VirtualTap/arp_handler.c",
                "iOS/VirtualTap/dhcp_parser.c",
                "iOS/VirtualTap/dhcp_builder.c",
                "iOS/VirtualTap/dns_handler.c",
                "iOS/VirtualTap/icmp_handler.c",
                "iOS/VirtualTap/icmpv6_handler.c",
                "iOS/VirtualTap/fragment_handler.c",
                "iOS/VirtualTap/ip_utils.c",
                
                // === Cedar (VPN protocol layer) ===
                "Cedar/Account.c",
                "Cedar/Admin.c",
                "Cedar/AzureClient.c",
                "Cedar/Bridge.c",
                "Cedar/BridgeUnix.c",
                "Cedar/Cedar.c",
                "Cedar/CedarPch.c",
                "Cedar/Client.c",
                "Cedar/Command.c",
                "Cedar/Connection.c",
                "Cedar/Console.c",
                "Cedar/Database.c",
                "Cedar/DDNS.c",
                "Cedar/Hub.c",
                "Cedar/Interop_OpenVPN.c",
                "Cedar/Interop_SSTP.c",
                "Cedar/IPsec.c",
                "Cedar/IPsec_EtherIP.c",
                "Cedar/IPsec_IKE.c",
                "Cedar/IPsec_IkePacket.c",
                "Cedar/IPsec_IPC.c",
                "Cedar/IPsec_L2TP.c",
                "Cedar/IPsec_PPP.c",
                "Cedar/Layer3.c",
                "Cedar/Link.c",
                "Cedar/Listener.c",
                "Cedar/Logging.c",
                "Cedar/Nat.c",
                "Cedar/NullLan.c",
                "Cedar/Protocol.c",
                "Cedar/Radius.c",
                "Cedar/Remote.c",
                "Cedar/Sam.c",
                "Cedar/SecureInfo.c",
                "Cedar/SecureNAT.c",
                "Cedar/SeLowUser.c",
                "Cedar/Server.c",
                "Cedar/Session.c",
                "Cedar/UdpAccel.c",
                "Cedar/Virtual.c",
                "Cedar/VLan.c",
                "Cedar/VLanUnix.c",
                "Cedar/WaterMark.c",
                "Cedar/WebUI.c",
                "Cedar/Wpc.c",
                
                // === Mayaqua (core library) ===
                "Mayaqua/Cfg.c",
                "Mayaqua/Encrypt.c",
                "Mayaqua/FileIO.c",
                "Mayaqua/Internat.c",
                "Mayaqua/Kernel.c",
                "Mayaqua/Mayaqua.c",
                "Mayaqua/Memory.c",
                "Mayaqua/Network.c",
                "Mayaqua/Object.c",
                "Mayaqua/OS.c",
                "Mayaqua/Pack.c",
                "Mayaqua/Secure.c",
                "Mayaqua/Str.c",
                "Mayaqua/Table.c",
                "Mayaqua/TcpIp.c",
                "Mayaqua/Tick64.c",
                "Mayaqua/Tracking.c",
                "Mayaqua/Unix.c"
            ],
            publicHeadersPath: "iOS/include",
            cSettings: [
                // Platform defines
                .define("UNIX"),
                .define("UNIX_IOS"),
                .define("UNIX_MACOS"),
                .define("CPU_64"),
                .define("_REENTRANT"),
                .define("REENTRANT"),
                .define("_THREAD_SAFE"),
                .define("_THREADSAFE"),
                .define("THREAD_SAFE"),
                .define("THREADSAFE"),
                .define("USE_OPENSSL"),
                .define("OPENSSL_API_COMPAT", to: "0x10100000L"),
                
                // Header search paths (all relative to src/)
                .headerSearchPath("."),
                .headerSearchPath("Cedar"),
                .headerSearchPath("Mayaqua"),
                .headerSearchPath("iOS"),
                .headerSearchPath("iOS/include"),
                .headerSearchPath("iOS/adapters"),
                .headerSearchPath("iOS/net"),
                .headerSearchPath("iOS/readline"),
                .headerSearchPath("iOS/VirtualTap/include"),
                
                // Suppress warnings for upstream code
                .unsafeFlags([
                    "-Wno-deprecated-declarations",
                    "-Wno-incompatible-pointer-types",
                    "-Wno-unused-variable",
                    "-Wno-unused-function",
                    "-Wno-format",
                    "-Wno-implicit-function-declaration",
                    "-Wno-int-conversion",
                    "-Wno-pointer-sign",
                    "-Wno-shorten-64-to-32"
                ])
            ],
            linkerSettings: [
                .linkedLibrary("iconv"),
                .linkedLibrary("z"),
                .linkedLibrary("resolv"),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration")
            ]
        )
    ],
    cLanguageStandard: .c11,
    cxxLanguageStandard: .cxx17
)

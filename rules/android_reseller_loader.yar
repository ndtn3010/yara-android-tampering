/*
 * android_reseller_loader.yar
 *
 * Detects a family of Android cheat-loader native libraries observed in
 * commercial reseller operations (Oct-Dec 2026). The loader is a small
 * ARM64 .so that:
 *   - decrypts an embedded config with a hardcoded AES-GCM key at init,
 *   - performs anti-debug / anti-hook sweeps,
 *   - installs inline hooks on libc sendto/recvfrom/connect,
 *   - calls back to a license server with Hiddify/1.0 as User-Agent.
 *
 * Companion writeup: https://ndtn3010-site.pages.dev/writeups/android-cheat-distribution-ti-2026-12
 *
 * Author:  ndtn3010
 * License: MIT
 */

import "elf"

rule Android_CheatLoader_ResellerA_2026 {
    meta:
        author      = "ndtn3010"
        description = "Android reseller cheat loader: 3-stage .init_array + Hiddify UA"
        date        = "2026-12-26"
        tlp         = "clear"
        reference   = "https://ndtn3010-site.pages.dev/writeups/android-cheat-distribution-ti-2026-12"
        severity    = "high"
        kind        = "loader"

    strings:
        $ua_hiddify   = "Hiddify/1.0"
        $endpoint_a   = "/api/redeem"
        $endpoint_b   = "/api/link"
        $tracer       = "TracerPid"
        $maps_path    = "/proc/self/maps"
        $frk          = "frida" ascii nocase
        $xpo          = "XposedBridge" ascii
        $zyg          = "zygisk" ascii nocase

        // the loader statically embeds this libc symbol trio for PLT walk
        $libc_sendto  = "sendto"   ascii
        $libc_recv    = "recvfrom" ascii
        $libc_conn    = "connect"  ascii

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        filesize < 4MB and
        $ua_hiddify and
        ($endpoint_a or $endpoint_b) and
        $tracer and $maps_path and
        any of ($frk, $xpo, $zyg) and
        all of ($libc_sendto, $libc_recv, $libc_conn)
}

rule Android_CheatLoader_HiddifyUA_Only {
    meta:
        author      = "ndtn3010"
        description = "Weak signal: ARM64 Android .so pinning Hiddify/1.0 User-Agent"
        date        = "2026-12-26"
        tlp         = "clear"
        notes       = "Use for retrohunts and corpus triage only; expect noise"
        severity    = "info"

    strings:
        $ua = "Hiddify/1.0"

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        filesize < 4MB and
        $ua
}

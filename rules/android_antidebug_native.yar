/*
 * android_antidebug_native.yar
 *
 * Generic anti-debug / anti-hook constants observed across multiple
 * Android native tampering families. Triggers are deliberately broad;
 * intended as *hunting* signals, not standalone verdicts.
 *
 * Author:  ndtn3010
 * License: MIT
 */

import "elf"

rule Android_Native_AntiDebug_Common {
    meta:
        author      = "ndtn3010"
        description = "Common anti-debug / anti-hook string constants in Android .so"
        date        = "2026-12-26"
        tlp         = "clear"
        severity    = "medium"
        kind        = "capability"

    strings:
        $proc_status   = "/proc/self/status"
        $tracerpid     = "TracerPid"
        $proc_task     = "/proc/self/task/"
        $proc_maps     = "/proc/self/maps"
        $frida_lib     = "libfrida" ascii nocase
        $frida_gad     = "frida-gadget" ascii nocase
        $xposed        = "XposedBridge"
        $zygisk        = "zygisk" ascii nocase
        $riru          = "riru" ascii nocase
        $magisk        = "magisk" ascii nocase
        $substrate     = "substrate" ascii nocase

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        3 of ($proc_status, $tracerpid, $proc_task, $proc_maps) and
        2 of ($frida_lib, $frida_gad, $xposed, $zygisk, $riru, $magisk, $substrate)
}

rule Android_Native_InlineHook_PLT_Walk {
    meta:
        author      = "ndtn3010"
        description = "Native library pulling libc PLT walk targets commonly used for inline hooks"
        date        = "2026-12-26"
        tlp         = "clear"
        severity    = "medium"
        kind        = "capability"

    strings:
        $dlsym   = "dlsym"
        $dlopen  = "dlopen"
        $libc    = "libc.so" ascii
        $sendto  = "sendto"
        $recv    = "recvfrom"
        $conn    = "connect"
        $read    = "read"
        $write   = "write"
        $open    = "open"

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        $dlsym and $dlopen and $libc and
        4 of ($sendto, $recv, $conn, $read, $write, $open)
}

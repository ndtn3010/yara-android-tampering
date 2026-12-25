/*
 * android_il2cpp_hooks.yar
 *
 * Signatures for native libraries that tamper with Unity il2cpp
 * runtimes: common il2cpp_* resolver patterns, metadata-rebind
 * strings, and the "GameAssembly" library targeting characteristic
 * of injection into il2cpp apps.
 *
 * These signatures target *injection scaffolding*, not the games
 * themselves. Intended for defenders / platform teams at Unity
 * mobile titles.
 *
 * Author:  ndtn3010
 * License: MIT
 */

import "elf"

rule Android_Native_Il2Cpp_Hook_Scaffold {
    meta:
        author      = "ndtn3010"
        description = "ARM64 Android .so pulling il2cpp runtime resolver strings"
        date        = "2026-12-26"
        tlp         = "clear"
        severity    = "high"
        kind        = "loader"

    strings:
        $libil2cpp   = "libil2cpp.so"
        $gameasm     = "GameAssembly"             // Unity Mono-less build
        $resolve     = "il2cpp_resolve_icall"
        $class_find  = "il2cpp_class_from_name"
        $method_find = "il2cpp_class_get_method_from_name"
        $get_type    = "il2cpp_type_get_object"
        $metadata    = "global-metadata.dat"
        $dlsym       = "dlsym"

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        $libil2cpp and
        3 of ($resolve, $class_find, $method_find, $get_type, $metadata) and
        $dlsym
}

rule Android_Native_Unity_MethodInfo_Patch {
    meta:
        author      = "ndtn3010"
        description = "Native library patching Unity MethodInfo.methodPointer pattern"
        date        = "2026-12-26"
        tlp         = "clear"
        severity    = "high"
        kind        = "patcher"
        notes       = "MethodInfo.methodPointer is the hot target for il2cpp tampering"

    strings:
        $mi    = "MethodInfo"
        $mp    = "methodPointer"
        $vpt   = "virtualMethodPointer"
        $iv    = "invoker_method"
        $mprot = "mprotect"

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        $mi and $mprot and
        2 of ($mp, $vpt, $iv)
}

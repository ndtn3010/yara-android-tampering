/*
 * android_zygote_module.yar
 *
 * Detects the shape of Zygisk / Riru modules — the loader scaffolding
 * used to inject native code into every Android process at zygote fork
 * time. Modules are often legitimate (root management, privacy
 * controls), so these rules are HUNTING signals, not verdicts.
 *
 * Author:  ndtn3010
 * License: MIT
 */

import "elf"

rule Android_Zygisk_Module_Shape {
    meta:
        author      = "ndtn3010"
        description = "ARM64 Android .so exporting Zygisk module entry points"
        date        = "2026-12-26"
        tlp         = "clear"
        severity    = "info"
        kind        = "capability"

    strings:
        $api_entry  = "zygisk_module_entry"
        $api_name   = "ZygiskModule"
        $cls_pre    = "preAppSpecialize"
        $cls_post   = "postAppSpecialize"
        $cls_pre_s  = "preServerSpecialize"
        $cls_post_s = "postServerSpecialize"

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        ($api_entry or $api_name) and
        2 of ($cls_pre, $cls_post, $cls_pre_s, $cls_post_s)
}

rule Android_Riru_Module_Shape {
    meta:
        author      = "ndtn3010"
        description = "ARM64 Android .so exporting Riru module entry points"
        date        = "2026-12-26"
        tlp         = "clear"
        severity    = "info"
        kind        = "capability"

    strings:
        $init       = "init"
        $onload     = "onModuleLoaded"
        $version    = "RIRU_MODULE_API_VERSION"
        $api_tok    = "RIRU_MODULE"

    condition:
        elf.type == elf.ET_DYN and
        elf.machine == elf.EM_AARCH64 and
        $init and
        2 of ($onload, $version, $api_tok)
}

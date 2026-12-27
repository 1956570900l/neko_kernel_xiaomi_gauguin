#!/usr/bin/env python3
"""Apply KernelSU inotify glue BEFORE the SUSFS 4.19 patch.

SUSFS's 50_add_susfs_in_kernel-4.19.patch hunk for fs/notify/fdinfo.c assumes
the baseline kernel already carries KernelSU's inotify change
(inotify_mark_user_mask()). Official 4.19.113 does NOT have it, so the SUSFS
patch fuzz-applies and corrupts fdinfo.c (implicit declaration + stray u32 mask).

This script makes the KernelSU-side changes so the SUSFS patch matches exactly
and the KernelSU compat layer compiles on official 4.19.113:
  1. fs/notify/inotify/inotify.h  -> add INOTIFY_USER_MASK + inotify_mark_user_mask
  2. fs/notify/fdinfo.c           -> replace the u32-mask block with inotify_mark_user_mask()
  3. drivers/kernelsu/compat/kernel_compat.h -> strscpy_pad guard 4.14.222 -> 5.1.0
     (strscpy_pad() landed in Linux 5.1; Xiaomi 4.19.113 lacks it)
  4. drivers/platform/msm/gsi/gsi.c -> simplify gsi_write_channel_scratch()
     signature under __GENKSYMS__ (its union-by-value param can't be expanded
     by genksyms -> "version generation failed" -> weak __crc -> link failure)
  5. lib/string.c -> add stpcpy() (clang lowers strcpy+strlen into stpcpy;
     Xiaomi 4.19.113 lacks it, so tty_io.o link fails with undefined stpcpy)

Idempotent: safe to run multiple times.
"""

import sys
import os
import re


def read(p):
    with open(p, 'r', encoding='utf-8', errors='ignore') as f:
        return f.read()


def write(p, s):
    with open(p, 'w', encoding='utf-8') as f:
        f.write(s)


def patch_inotify_h(root):
    p = os.path.join(root, 'fs', 'notify', 'inotify', 'inotify.h')
    s = read(p)
    if 'inotify_mark_user_mask' in s:
        print('inotify.h: already patched')
        return
    anchor = 'extern void inotify_ignored_and_remove_idr(struct fsnotify_mark *fsn_mark,'
    assert anchor in s, 'inotify.h: anchor not found'
    block = (
        '#define INOTIFY_USER_MASK (IN_ALL_EVENTS | IN_ONESHOT | IN_EXCL_UNLINK)\n'
        '\n'
        'static inline __u32 inotify_mark_user_mask(struct fsnotify_mark *fsn_mark)\n'
        '{\n'
        '\treturn fsn_mark->mask & INOTIFY_USER_MASK;\n'
        '}\n'
        '\n'
    )
    s = s.replace(anchor, block + anchor, 1)
    write(p, s)
    print('inotify.h: added INOTIFY_USER_MASK + inotify_mark_user_mask')


def patch_fdinfo(root):
    p = os.path.join(root, 'fs', 'notify', 'fdinfo.c')
    s = read(p)
    if 'u32 mask = mark->mask & IN_ALL_EVENTS;' not in s:
        print('fdinfo.c: already patched (no u32 mask block)')
        return
    T = '\t'
    old = (
        T * 2 + '/*\n' +
        T * 2 + ' * IN_ALL_EVENTS represents all of the mask bits\n' +
        T * 2 + ' * that we expose to userspace.  There is at\n' +
        T * 2 + ' * least one bit (FS_EVENT_ON_CHILD) which is\n' +
        T * 2 + ' * used only internally to the kernel.\n' +
        T * 2 + ' */\n' +
        T * 2 + 'u32 mask = mark->mask & IN_ALL_EVENTS;\n' +
        T * 2 + 'seq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:%x ",\n' +
        T * 3 + '   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n' +
        T * 3 + '   mask, mark->ignored_mask);'
    )
    new = (
        T * 2 + 'seq_printf(m, "inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 ",\n' +
        T * 3 + '   inode_mark->wd, inode->i_ino, inode->i_sb->s_dev,\n' +
        T * 3 + '   inotify_mark_user_mask(mark));'
    )
    assert old in s, 'fdinfo.c: mask block not found'
    s = s.replace(old, new, 1)
    write(p, s)
    print('fdinfo.c: replaced mask block with inotify_mark_user_mask')


def patch_kernel_compat(root):
    p = os.path.join(root, 'drivers', 'kernelsu', 'compat', 'kernel_compat.h')
    if not os.path.exists(p):
        print('kernel_compat.h: not found (skip)')
        return
    s = read(p)
    if 'KERNEL_VERSION(5, 1, 0)' in s:
        print('kernel_compat.h: already patched')
        return
    old = 'KERNEL_VERSION(4, 14, 222)'
    assert old in s, 'kernel_compat.h: strscpy_pad guard not found'
    s = s.replace(old, 'KERNEL_VERSION(5, 1, 0)', 1)
    write(p, s)
    print('kernel_compat.h: fixed strscpy_pad guard 4.14.222 -> 5.1.0')


def patch_module_rel_crcs(root):
    """Official 4.19.113 gsi.o emits R_AARCH64_ABS32 for the weak
    __crc_gsi_write_channel_scratch symbol, which fails under the -shared PIE
    vmlinux link. CONFIG_MODULE_REL_CRCS switches __CRC_SYMBOL to relative
    CRCs (.long __crc_x - .) and avoids ABS32 entirely. It is a bool with no
    prompt, so a bare CONFIG_MODULE_REL_CRCS=y in defconfig is ignored by
    kconfig (sym_calc_value only honours rev_dep/select for invisible
    symbols); give it a default y instead."""
    p = os.path.join(root, 'init', 'Kconfig')
    if not os.path.exists(p):
        print('init/Kconfig: not found (skip)')
        return
    s = read(p)
    if 'MODULE_REL_CRCS' not in s:
        print('init/Kconfig: MODULE_REL_CRCS missing (skip)')
        return
    if re.search(r'config MODULE_REL_CRCS[ \t]*\n[ \t]*bool[ \t]*\n[ \t]*depends on MODVERSIONS[ \t]*\n[ \t]*default y', s):
        print('init/Kconfig: MODULE_REL_CRCS already has default y')
        return
    pattern = re.compile(r'(config MODULE_REL_CRCS[ \t]*\n[ \t]*bool[ \t]*\n[ \t]*depends on MODVERSIONS)(\n)')
    assert pattern.search(s), 'init/Kconfig: MODULE_REL_CRCS block not matched'
    s = pattern.sub(r'\1\n\tdefault y\2', s, count=1)
    write(p, s)
    print('init/Kconfig: added default y to MODULE_REL_CRCS')


def patch_rtic(root):
    """Official 4.19.113 marks struct selinux_state __rticdata (section
    .bss.rtic). clang + GNU ld then trips 'relocation truncated to fit:
    R_AARCH64_ADR_PREL_PG_HI21 against selinux_state defined in .bss.rtic'.
    neko 4.19.272 removed __rticdata entirely. Neutralize the macro so those
    objects land back in the normal .bss; the RTIC_BSS linker input simply
    becomes empty."""
    p = os.path.join(root, 'include', 'linux', 'init.h')
    if not os.path.exists(p):
        print('init.h: not found (skip)')
        return
    s = read(p)
    if '__rticdata' not in s:
        print('init.h: __rticdata missing (skip)')
        return
    if not re.search(r'#define __rticdata\s+__attribute__', s):
        print('init.h: __rticdata already neutralized')
        return
    pattern = re.compile(r'#define __rticdata\s+__attribute__\(\(section\("\.bss\.rtic"\)\)\)')
    assert pattern.search(s), 'init.h: __rticdata definition not matched'
    s = pattern.sub('#define __rticdata', s, count=1)
    write(p, s)
    print('init.h: neutralized __rticdata')


def patch_gsi_scratch(root):
    """Official 4.19.113 gsi_write_channel_scratch() passes
    'union __packed gsi_channel_scratch val' BY VALUE. genksyms must fully
    expand that union to version the symbol, but the union's packed member
    structs trip genksyms -> 'version generation failed' -> __crc_... stays
    weak/undefined -> the vmlinux -shared link fails. Official 113 and neko 272
    share IDENTICAL genksyms sources, so the STOCK kernel hits the same
    failure: this symbol is a DEAD export (no CRC = unusable to any modversions
    module). The correct fix is to DROP the export entirely so genksyms never
    tries to version it and no weak __crc relocation is emitted. The function
    stays (non-static) for any built-in caller; it just stops being exported."""
    p = os.path.join(root, 'drivers', 'platform', 'msm', 'gsi', 'gsi.c')
    if not os.path.exists(p):
        print('gsi.c: not found (skip)')
        return
    s = read(p)
    changed = False
    # 1) simplify signature under __GENKSYMS__ (harmless; kept for reference)
    if '__GENKSYMS__' not in s:
        old = ('int gsi_write_channel_scratch(unsigned long chan_hdl,\n'
               '\t\tunion __packed gsi_channel_scratch val)')
        new = ('#ifdef __GENKSYMS__\n'
               'int gsi_write_channel_scratch(unsigned long chan_hdl, unsigned long val)\n'
               '#else\n'
               'int gsi_write_channel_scratch(unsigned long chan_hdl,\n'
               '\t\tunion __packed gsi_channel_scratch val)\n'
               '#endif')
        assert old in s, 'gsi.c: gsi_write_channel_scratch definition not found'
        s = s.replace(old, new, 1)
        changed = True
        print('gsi.c: simplified gsi_write_channel_scratch signature for genksyms')
    # 2) drop the dead export (the real fix)
    exp = 'EXPORT_SYMBOL(gsi_write_channel_scratch);'
    if exp in s:
        s = s.replace(exp, '/* EXPORT_SYMBOL(gsi_write_channel_scratch) dropped: union-by-value param cannot be CRC-versioned by genksyms */', 1)
        changed = True
        print('gsi.c: dropped EXPORT_SYMBOL(gsi_write_channel_scratch)')
    if changed:
        write(p, s)
    print('gsi.c: done')


def patch_string_stpcpy(root):
    """clang lowers strcpy+strlen patterns into stpcpy() calls, but Xiaomi
    4.19.113 does not carry stpcpy (it landed upstream in 5.10). neko 4.19.272
    added a tiny stpcpy to lib/string.c for exactly this clang lowering. Port
    it in so the tty_io.o link (show_cons_active) resolves stpcpy."""
    p = os.path.join(root, 'lib', 'string.c')
    if not os.path.exists(p):
        print('lib/string.c: not found (skip)')
        return
    s = read(p)
    if 'char *stpcpy(' in s:
        print('lib/string.c: stpcpy already present')
        return
    anchor = 'EXPORT_SYMBOL(strcpy);\n#endif\n\n#ifndef __HAVE_ARCH_STRNCPY'
    assert anchor in s, 'lib/string.c: strcpy anchor not found'
    stpcpy = (
        '/**\n'
        ' * stpcpy - copy a string from src to dest returning a pointer to the new end\n'
        ' *          of dest, including src\'s %NUL-terminator. May overrun dest.\n'
        ' * @dest: pointer to end of string being copied into. Must be large enough\n'
        ' *        to receive copy.\n'
        ' * @src: pointer to the beginning of string being copied from. Must not overlap\n'
        ' *       dest.\n'
        ' *\n'
        ' * stpcpy differs from strcpy in a key way: the return value is a pointer\n'
        ' * to the new %NUL-terminating character in @dest. (For strcpy, the return\n'
        ' * value is a pointer to the start of @dest). This interface is considered\n'
        " * unsafe as it doesn't perform bounds checking of the inputs. As such it's\n"
        ' * not recommended for usage. Instead, its definition is provided in case\n'
        ' * the compiler lowers other libcalls to stpcpy.\n'
        ' */\n'
        'char *stpcpy(char *__restrict__ dest, const char *__restrict__ src);\n'
        'char *stpcpy(char *__restrict__ dest, const char *__restrict__ src)\n'
        '{\n'
        "\twhile ((*dest++ = *src++) != '\\0')\n"
        '\t\t/* nothing */;\n'
        '\treturn --dest;\n'
        '}\n'
        'EXPORT_SYMBOL(stpcpy);\n'
    )
    s = s.replace(anchor,
                  'EXPORT_SYMBOL(strcpy);\n#endif\n\n' + stpcpy + '\n#ifndef __HAVE_ARCH_STRNCPY',
                  1)
    write(p, s)
    print('lib/string.c: added stpcpy')


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    patch_inotify_h(root)
    patch_fdinfo(root)
    patch_kernel_compat(root)
    patch_module_rel_crcs(root)
    patch_rtic(root)
    patch_gsi_scratch(root)
    patch_string_stpcpy(root)
    print('susfs inotify glue: OK')


if __name__ == '__main__':
    main()

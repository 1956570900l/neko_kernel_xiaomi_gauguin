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

Idempotent: safe to run multiple times.
"""

import sys
import os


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


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    patch_inotify_h(root)
    patch_fdinfo(root)
    patch_kernel_compat(root)
    print('susfs inotify glue: OK')


if __name__ == '__main__':
    main()

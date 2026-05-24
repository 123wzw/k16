#ifndef __COMPAT_H__
#define __COMPAT_H__

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define BPF_CORE_READ_COMPAT(src, member)                            \
    ({                                                                \
        typeof(src->member) ___val;                                   \
        if (bpf_core_field_exists(src->member)) {                     \
            bpf_core_read(&___val, sizeof(___val), &src->member);     \
        } else {                                                      \
            __builtin_memset(&___val, 0, sizeof(___val));             \
        }                                                             \
        ___val;                                                       \
    })

#define BPF_CORE_READ_STR_COMPAT(dst, size, src)                     \
    ({                                                                \
        long ___ret;                                                  \
        if (bpf_core_field_exists(src)) {                             \
            ___ret = bpf_core_read_str(dst, size, src);              \
        } else {                                                      \
            ___ret = -1;                                              \
        }                                                             \
        ___ret;                                                       \
    })

#endif

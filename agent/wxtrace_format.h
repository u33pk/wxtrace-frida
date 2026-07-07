#ifndef WXTRACE_FORMAT_H
#define WXTRACE_FORMAT_H

#include <stdint.h>
#include <stddef.h>

#define WXTRACE_RECORD_SLOT 288

enum trace_record_type {
    TRACE_REC_BB_ENTER = 1,
    TRACE_REC_BB_EXIT = 2,
    TRACE_REC_JNI_CALL = 3,
    TRACE_REC_JNI_RET = 4,
    TRACE_REC_MEM_SNAPSHOT = 5,
};

struct trace_bb_enter {
    uint8_t  type;
    uint8_t  flags;
    uint16_t pad;
    uint32_t tid;
    uint64_t pc;
    uint64_t timestamp;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pstate;
} __attribute__((packed));

struct trace_jni_call {
    uint8_t  type;
    uint8_t  fn_index;
    uint16_t pad;
    uint32_t tid;
    uint64_t return_addr;
    uint64_t timestamp;
    uint64_t args[8];
} __attribute__((packed));

struct trace_jni_ret {
    uint8_t  type;
    uint8_t  fn_index;
    uint16_t pad;
    uint32_t tid;
    uint64_t return_addr;
    uint64_t timestamp;
    uint64_t ret_value;
} __attribute__((packed));

struct trace_mem_snapshot {
    uint8_t  type;
    uint8_t  part_idx;
    uint16_t total_parts;
    uint32_t tid;
    uint64_t region_addr;
    uint64_t region_size;
    uint64_t timestamp;
    uint8_t  data[256];
} __attribute__((packed));

#endif

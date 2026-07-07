#include "wxtrace_format.h"
#include "frida-gum.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#define AGENT_LOG_TAG "wxtrace-frida"
#define TRACE_PATH_PREFIX "/data/local/tmp/wxtrace_"

static GumStalker *g_stalker = NULL;
static GumStalkerTransformer *g_transformer = NULL;
static FILE *g_trace_file = NULL;
static gchar g_trace_path[256] = {0};
static volatile guint64 g_timestamp = 0;
static volatile gboolean g_tracing = FALSE;

static void trace_bb_callout(GumCpuContext *cpu_context, gpointer user_data);
static void transform_block(GumStalkerIterator *iterator, GumStalkerOutput *output, gpointer user_data);

static void log_info(const gchar *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    g_logv(AGENT_LOG_TAG, G_LOG_LEVEL_INFO, fmt, args);
    va_end(args);
}

static void log_error(const gchar *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    g_logv(AGENT_LOG_TAG, G_LOG_LEVEL_ERROR, fmt, args);
    va_end(args);
}

static void write_bb_enter(GumCpuContext *ctx)
{
    if (G_UNLIKELY(!g_tracing || g_trace_file == NULL))
        return;

    struct trace_bb_enter rec;
    memset(&rec, 0, sizeof(rec));

    rec.type = TRACE_REC_BB_ENTER;
    rec.flags = 0;
    rec.pad = 0;
    rec.tid = (uint32_t) gum_process_get_current_thread_id();
    rec.timestamp = (uint64_t) g_atomic_int_add((volatile gint *) &g_timestamp, 1);

#ifdef __aarch64__
    GumArm64CpuContext *arm = ctx;
#else
    GumArm64CpuContext *arm = &ctx->arm64;
#endif
    rec.pc = arm->pc;
    rec.sp = arm->sp;
    rec.pstate = arm->nzcv;

    memcpy(rec.regs, arm->x, sizeof(arm->x));
    rec.regs[29] = arm->fp;
    rec.regs[30] = arm->lr;

    size_t written = fwrite(&rec, 1, sizeof(rec), g_trace_file);
    if (written != sizeof(rec)) {
        log_error("failed to write bb_enter record: %s", strerror(errno));
    }
}

static void trace_bb_callout(GumCpuContext *cpu_context, gpointer user_data)
{
    (void) user_data;
    write_bb_enter(cpu_context);
}

static void transform_block(GumStalkerIterator *iterator, GumStalkerOutput *output, gpointer user_data)
{
    (void) output;
    (void) user_data;

    const cs_insn *insn;
    gboolean first = TRUE;

    while (gum_stalker_iterator_next(iterator, &insn)) {
        if (first) {
            gum_stalker_iterator_put_callout(iterator, trace_bb_callout, NULL, NULL);
            first = FALSE;
        }
        gum_stalker_iterator_keep(iterator);
    }
}

__attribute__((visibility("default")))
void trace_agent_init(void)
{
    if (g_stalker != NULL) {
        log_info("agent already initialized");
        return;
    }

    pid_t pid = getpid();
    g_snprintf(g_trace_path, sizeof(g_trace_path), "%s%d.trace", TRACE_PATH_PREFIX, pid);

    g_trace_file = fopen(g_trace_path, "wb");
    if (g_trace_file == NULL) {
        log_error("failed to open trace file %s: %s", g_trace_path, strerror(errno));
        return;
    }

    gum_init_embedded();

    g_stalker = gum_stalker_new();
    g_transformer = gum_stalker_transformer_make_from_callback(transform_block, NULL, NULL);

    g_atomic_int_set((volatile gint *) &g_timestamp, 1);
    g_tracing = TRUE;

    gum_stalker_follow_me(g_stalker, g_transformer, NULL);

    log_info("tracing started, writing to %s", g_trace_path);
}

__attribute__((visibility("default")))
void trace_agent_stop(void)
{
    if (!g_tracing || g_stalker == NULL)
        return;

    g_tracing = FALSE;

    gum_stalker_unfollow_me(g_stalker);

    if (g_trace_file != NULL) {
        fflush(g_trace_file);
        fclose(g_trace_file);
        g_trace_file = NULL;
        log_info("trace file closed: %s", g_trace_path);
    }

    if (g_transformer != NULL) {
        g_object_unref(g_transformer);
        g_transformer = NULL;
    }

    if (g_stalker != NULL) {
        g_object_unref(g_stalker);
        g_stalker = NULL;
    }

    gum_deinit_embedded();
}

/*
 * A tiny constructor so the agent can also be loaded via LD_PRELOAD or
 * dlopen without an explicit init call. Not used when injected via dlsym.
 */
__attribute__((constructor))
static void auto_init(void)
{
    trace_agent_init();
}

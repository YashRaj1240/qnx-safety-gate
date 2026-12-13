/*
 * QNX SDP 8.0 Native Safety Gate Resource Manager (/dev/safety_gate)
 * Uses:
 *  - QNX Resource Manager (dispatch_create, iofunc_func_init, resmgr_attach)
 *  - QNX Periodic Pulse Timer (pulse_attach, ConnectAttach, SIGEV_PULSE_INIT, timer_create)
 *  - QNX Structured System Logging (slog2_register, slog2f)
 *  - Real-time Scheduling (SCHED_FIFO when permitted)
 */

#include "safety_policy.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __QNX__
#include <sched.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#endif

#define SAFETY_DEVICE_PATH "/dev/safety_gate"

static SafetyGateState g_gate;

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t monotonic_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

#ifdef __QNX__
#define SAFETY_WATCHDOG_PULSE (_PULSE_CODE_MINAVAIL + 1)
static slog2_buffer_t g_slog_buf = NULL;

static void init_slog(void) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = "safety_gate";
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "firewall";
    cfg.buffer_config[0].num_pages = 4;
    slog2_register(&cfg, &g_slog_buf, 0);
}

static int watchdog_pulse_handler(message_context_t *ctp, int code, unsigned flags, void *handle) {
    (void)ctp;
    (void)code;
    (void)flags;
    (void)handle;
    safety_gate_pulse_tick(&g_gate, monotonic_ms());
    return 0;
}

static int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    static char payload[1024];
    int status;
    int len;
    int nbytes;

    if ((status = iofunc_read_verify(ctp, msg, ocb, NULL)) != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    len = safety_gate_format_json(&g_gate, payload, sizeof(payload));
    if (len < 0) {
        return EIO;
    }
    if (ocb->offset >= len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }

    nbytes = len - (int)ocb->offset;
    if ((uint32_t)nbytes > msg->i.nbytes) {
        nbytes = (int)msg->i.nbytes;
    }

    SETIOV(&ctp->iov[0], payload + ocb->offset, nbytes);
    _IO_SET_READ_NBYTES(ctp, nbytes);
    ocb->offset += nbytes;
    return _RESMGR_NPARTS(1);
}

static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    char input[256];
    int status;
    int nbytes;
    char *newline;
    uint64_t t0_us;
    GateDecisionRecord dec;

    if ((status = iofunc_write_verify(ctp, msg, ocb, NULL)) != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    nbytes = (int)msg->i.nbytes;
    if (nbytes <= 0 || nbytes >= (int)sizeof(input)) {
        return EINVAL;
    }
    if (resmgr_msgread(ctp, input, nbytes, sizeof(msg->i)) == -1) {
        return errno;
    }
    input[nbytes] = '\0';
    newline = strpbrk(input, "\r\n");
    if (newline != NULL) {
        *newline = '\0';
    }

    if (strcmp(input, "RESET") == 0) {
        safety_gate_init(&g_gate, monotonic_ms());
    } else if (strcmp(input, "SIMULATE_FAULT") == 0) {
        if (g_slog_buf != NULL) {
            slog2f(g_slog_buf, 0, SLOG2_ERROR,
                   "Fault injected in /dev/safety_gate; triggering microkernel isolation recovery");
        }
        abort();
    } else {
        t0_us = monotonic_us();
        int rc = safety_gate_apply_command(&g_gate, input, monotonic_ms(), &dec);
        if (rc < 0) {
            return EINVAL;
        }
        if (rc == 0) {
            uint32_t elapsed_us = (uint32_t)(monotonic_us() - t0_us);
            if (elapsed_us == 0U) elapsed_us = 1U;
            size_t last_idx = (g_gate.audit_head + SAFETY_AUDIT_CAP - 1U) % SAFETY_AUDIT_CAP;
            g_gate.audit[last_idx].eval_latency_us = elapsed_us;
            if (g_gate.min_eval_us == 0U || elapsed_us < g_gate.min_eval_us) {
                g_gate.min_eval_us = elapsed_us;
            }
            if (elapsed_us > g_gate.max_eval_us) {
                g_gate.max_eval_us = elapsed_us;
            }
            if (elapsed_us > SAFETY_BUDGET_US) {
                g_gate.deadline_misses++;
            }

            if (g_slog_buf != NULL) {
                int sev = (dec.verdict == VERDICT_ALLOW) ? SLOG2_INFO : SLOG2_WARNING;
                slog2f(g_slog_buf, 0, sev, "verdict=%s action=%s rule=%s latency=%uus",
                       safety_verdict_name(dec.verdict),
                       safety_action_name(dec.action),
                       dec.rule_code,
                       elapsed_us);
            }
        }
    }

    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    return EOK;
}

int main(int argc, char *argv[]) {
    dispatch_t             *dpp;
    resmgr_attr_t           rattr;
    resmgr_connect_funcs_t  cfuncs;
    resmgr_io_funcs_t       iofuncs;
    iofunc_attr_t           attr;
    dispatch_context_t     *ctp;
    struct sched_param      sp;
    struct sigevent         event;
    struct itimerspec       timer;
    timer_t                 timerid;
    int                     coid;
    const char             *dev_path = (argc > 1) ? argv[1] : SAFETY_DEVICE_PATH;

    init_slog();
    safety_gate_init(&g_gate, monotonic_ms());

    /* Attempt real-time FIFO priority for deterministic safety gate execution */
    sp.sched_priority = 20;
    sched_setscheduler(0, SCHED_FIFO, &sp);

    if ((dpp = dispatch_create()) == NULL) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &iofuncs);
    iofuncs.read = io_read;
    iofuncs.write = io_write;

    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);
    if (resmgr_attach(dpp, &rattr, dev_path, _FTYPE_ANY, 0, &cfuncs, &iofuncs, &attr) == -1) {
        perror("resmgr_attach");
        dispatch_destroy(dpp);
        return EXIT_FAILURE;
    }

    /* Register deterministic 250ms QNX pulse watchdog timer */
    coid = message_connect(dpp, MSG_FLAG_SIDE_CHANNEL);
    if (coid != -1 && pulse_attach(dpp, 0, SAFETY_WATCHDOG_PULSE, &watchdog_pulse_handler, NULL) != -1) {
        SIGEV_PULSE_INIT(&event, coid, SIGEV_PULSE_PRIO_INHERIT, SAFETY_WATCHDOG_PULSE, 0);
        if (timer_create(CLOCK_MONOTONIC, &event, &timerid) == 0) {
            timer.it_value.tv_sec = 0;
            timer.it_value.tv_nsec = 250000000L;
            timer.it_interval.tv_sec = 0;
            timer.it_interval.tv_nsec = 250000000L;
            timer_settime(timerid, 0, &timer, NULL);
        }
    }

    ctp = dispatch_context_alloc(dpp);
    printf("[safety_gate_resmgr] QNX 8.0 Safety Firewall active on %s\n", dev_path);
    if (g_slog_buf != NULL) {
        slog2f(g_slog_buf, 0, SLOG2_INFO, "Attached zero-trust AI safety gate at %s", dev_path);
    }

    while (1) {
        if ((ctp = dispatch_block(ctp)) == NULL) {
            perror("dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }

    dispatch_destroy(dpp);
    return EXIT_SUCCESS;
}
#else
int main(void) {
    char json[1024];
    safety_gate_init(&g_gate, 0U);
    safety_gate_format_json(&g_gate, json, sizeof(json));
    printf("Host check OK: %s", json);
    return 0;
}
#endif

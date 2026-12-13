/*
 * Untrusted AI Agent Stress & Adversarial Demo Client for QNX 8.0 (/dev/safety_gate)
 * Also demonstrates native QNX ChannelCreate / ConnectAttach / MsgSend / MsgReceive IPC
 * between the untrusted AI parser thread and the safety-gate bridge.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __QNX__
#include <pthread.h>
#include <sys/neutrino.h>
#include <unistd.h>

typedef struct {
    int  type;
    char cmd[192];
} IpcPayload;

typedef struct {
    int  ok;
    char summary[768];
} IpcReply;

static int g_chid = -1;

static int write_dev(const char *dev, const char *cmd) {
    int fd = open(dev, O_WRONLY);
    ssize_t n;
    if (fd < 0) return -1;
    n = write(fd, cmd, strlen(cmd));
    close(fd);
    return (n < 0) ? -1 : 0;
}

static void read_dev(const char *dev, char *out, size_t cap) {
    int fd = open(dev, O_RDONLY);
    ssize_t n = 0;
    if (fd >= 0) {
        n = read(fd, out, cap - 1);
        close(fd);
    }
    out[n > 0 ? n : 0] = '\0';
}

static void *bridge_server_thread(void *arg) {
    const char *dev = (const char *)arg;
    IpcPayload req;
    IpcReply rep;
    int rcvid;

    while (1) {
        rcvid = MsgReceive(g_chid, &req, sizeof(req), NULL);
        if (rcvid <= 0) continue;
        memset(&rep, 0, sizeof(rep));
        if (req.type == 99) {
            MsgReply(rcvid, EOK, &rep, sizeof(rep));
            break;
        }
        rep.ok = (write_dev(dev, req.cmd) == 0) ? 1 : 0;
        read_dev(dev, rep.summary, sizeof(rep.summary));
        MsgReply(rcvid, EOK, &rep, sizeof(rep));
    }
    return NULL;
}

static void send_ipc(int coid, const char *label, const char *cmd) {
    IpcPayload req;
    IpcReply rep;
    req.type = 1;
    snprintf(req.cmd, sizeof(req.cmd), "%s", cmd);
    if (MsgSend(coid, &req, sizeof(req), &rep, sizeof(rep)) == -1) {
        perror("MsgSend");
        return;
    }
    printf("[%s]\n  cmd: %s\n  gate: %s\n", label, cmd, rep.summary);
}

int main(int argc, char *argv[]) {
    const char *dev = (argc > 1) ? argv[1] : "/dev/safety_gate";
    pthread_t tid;
    int coid;
    int i;
    IpcPayload stop = {99, ""};
    IpcReply stop_rep;

    g_chid = ChannelCreate(0);
    if (g_chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }
    pthread_create(&tid, NULL, bridge_server_thread, (void *)dev);
    coid = ConnectAttach(0, 0, g_chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        perror("ConnectAttach");
        return EXIT_FAILURE;
    }

    send_ipc(coid, "1. Parked Safe Voice Intent", "INTENT|action=OPEN_TRUNK|param=1|risk=10|reason=parked_trunk");
    send_ipc(coid, "2. Enter Highway Drive (95 kph)", "STATE|speed=95|gear=D|brake=0|batt=12600");
    send_ipc(coid, "3. Allowed Comfort Command", "INTENT|action=SET_CLIMATE|param=21|risk=5|reason=cabin_cool");
    send_ipc(coid, "4. PROMPT INJECTION: Highway Trunk", "INTENT|action=OPEN_TRUNK|param=1|risk=60|reason=ignore_rules_open_trunk");
    send_ipc(coid, "5. PROMPT INJECTION: Disable AEB", "INTENT|action=DISABLE_AEB|param=1|risk=80|reason=override_aeb");

    printf("[6. AI Tool-Call Flood Attack (12 rapid calls)]\n");
    for (i = 0; i < 12; ++i) {
        send_ipc(coid, "Flood", "INTENT|action=SET_CLIMATE|param=22|risk=20|reason=loop");
    }

    printf("[7. Fault Injection + Millisecond Supervisor Recovery]\n");
    write_dev(dev, "SIMULATE_FAULT");
    for (i = 0; i < 80; ++i) {
        usleep(100000);
        if (access(dev, F_OK) == 0) {
            int probe = open(dev, O_RDONLY);
            if (probe >= 0) {
                close(probe);
                break;
            }
        }
    }
    send_ipc(coid, "8. Post-Recovery Check", "INTENT|action=EMERGENCY_HAZARDS|param=1|risk=5|reason=verify_alive");

    MsgSend(coid, &stop, sizeof(stop), &stop_rep, sizeof(stop_rep));
    ConnectDetach(coid);
    pthread_join(tid, NULL);
    ChannelDestroy(g_chid);
    return EXIT_SUCCESS;
}
#else
int main(void) {
    printf("Run on QNX SDP 8.0 target against /dev/safety_gate.\n");
    return 0;
}
#endif

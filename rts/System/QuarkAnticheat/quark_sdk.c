#include "quark_sdk.h"
#include "quark_attest.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <pthread.h>

// Mirrored by SOCKET_PATH in quark_daemon/src/main.rs and ListenStream= in
// quark.socket. /run/quark/ is created by root (systemd), so unlike /tmp no
// unprivileged process can pre-create this path and impersonate the daemon,
// and systemd-tmpfiles never ages it out. Deliberately not overridable at run
// time: a game must not be pointable at a socket of the user's choosing.
#define QUARK_SOCKET_PATH "/run/quark/quark.sock"

#define CMD_REGISTER_GAME 1
#define CMD_REGISTER_VAR  2
#define CMD_UPDATE_VAR    3
#define CMD_ATTEST        4

// CMD_ATTEST reply, mirrored by quark_daemon/src/attest.rs:
// [status:1][len:u16 LE][len bytes], len == QUARK_RESPONSE_SIZE when status is 0.
#define QUARK_ATTEST_REPLY_HEADER_SIZE 3
#define QUARK_ATTEST_STATUS_OK 0
// The daemon may wait up to quark_cli's own 3 s netlink timeout before it
// answers; give it a little more than that.
#define QUARK_ATTEST_TIMEOUT_MS 5000

// How often the watchdog thread checks the daemon connection is still alive.
#define QUARK_WATCHDOG_INTERVAL_SEC 1

static int quark_socket_fd = -1;
static pthread_mutex_t quark_fd_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_t quark_watchdog_thread;
// Serializes whole request/reply exchanges on the socket, so a CMD_ATTEST
// waiting for its reply never interleaves with another thread's
// register/update packet.
static pthread_mutex_t quark_io_mutex = PTHREAD_MUTEX_INITIALIZER;

// Reported by the daemon (originally the kernel module) alongside the
// registration ack. Guarded by quark_fd_mutex like quark_socket_fd, since
// they're only meaningful together (both reset when the connection drops).
static int quark_is_testing_build = 0;
static char quark_kernel_version[17] = "";
static int quark_bpf_lsm_active = 0;

// Wire layout of the daemon's CMD_REGISTER_GAME reply, mirrored by REGISTER_ACK_SIZE in
// quark_daemon/src/main.rs: [ok:1][is_testing_build:1][version:16][bpf_lsm_active:1].
#define QUARK_REGISTER_ACK_SIZE 19

// Caller holds quark_io_mutex.
static int send_packet_locked(uint32_t command, const void *payload, uint32_t payload_len) {
    if (quark_socket_fd == -1) {
        return -1;
    }

    uint8_t header[8];
    // Use native endian since SDK and daemon run on the same system
    memcpy(&header[0], &command, 4);
    memcpy(&header[4], &payload_len, 4);

    if (write(quark_socket_fd, header, 8) != 8) {
        return -1;
    }

    if (payload_len > 0 && payload) {
        if (write(quark_socket_fd, payload, payload_len) != (ssize_t)payload_len) {
            return -1;
        }
    }

    return 0;
}

static int send_packet(uint32_t command, const void *payload, uint32_t payload_len) {
    pthread_mutex_lock(&quark_io_mutex);
    int ret = send_packet_locked(command, payload, payload_len);
    pthread_mutex_unlock(&quark_io_mutex);
    return ret;
}

// Reads exactly len bytes, giving up after timeout_ms without progress.
// Caller holds quark_io_mutex. Returns 0 on success, -1 otherwise.
static int read_full_timeout(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    size_t got = 0;
    while (got < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int ready = poll(&pfd, 1, timeout_ms);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready <= 0) {
            return -1;
        }
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

// Runs for as long as the daemon connection is alive. If it drops (daemon
// killed, crashed, or the connection otherwise closes), this is treated as
// the anticheat's supervision having disappeared: the game must not be
// allowed to keep running unsupervised, so this thread terminates the whole
// process immediately.
static void *quark_watchdog_main(void *arg) {
    (void)arg;

    for (;;) {
        sleep(QUARK_WATCHDOG_INTERVAL_SEC);

        pthread_mutex_lock(&quark_fd_mutex);
        int fd = quark_socket_fd;
        pthread_mutex_unlock(&quark_fd_mutex);

        // quark_sdk_close() was called deliberately; nothing left to watch.
        if (fd == -1) {
            return NULL;
        }

        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int ready = poll(&pfd, 1, 0);
        if (ready < 0) {
            continue; // interrupted by a signal or similar transient error, retry next tick
        }

        int disconnected = 0;
        const unsigned int revents = (unsigned int)pfd.revents;
        const unsigned int hangup_mask = (unsigned int)POLLHUP | (unsigned int)POLLERR | (unsigned int)POLLNVAL;
        if (ready > 0 && (revents & hangup_mask)) {
            disconnected = 1;
        } else if (ready > 0 && (revents & (unsigned int)POLLIN)) {
            // Outside registration the daemon only sends data in reply to
            // CMD_ATTEST, which quark_sdk_attest() reads itself; otherwise the
            // only thing that should make the socket readable is the peer
            // closing it. Peek (never consume) to tell EOF from a reply.
            char peek_buf[1];
            ssize_t n = recv(fd, peek_buf, sizeof(peek_buf), MSG_PEEK | MSG_DONTWAIT);
            if (n == 0) {
                disconnected = 1;
            }
        }

        if (disconnected) {
            (void)fprintf(stderr, "[QUARK-SDK] FATAL: lost connection to the Quark Anticheat daemon. "
                             "Refusing to continue unsupervised.\n");
            (void)fflush(stderr);
            _exit(137);
        }
    }
}

int quark_sdk_init(void) {
    struct sockaddr_un addr;

    quark_socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (quark_socket_fd == -1) {
        perror("[QUARK-SDK] socket creation failed");
        return -1;
    }

    memset(&addr, 0, sizeof(struct sockaddr_un));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, QUARK_SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(quark_socket_fd, (struct sockaddr *)&addr, sizeof(struct sockaddr_un)) == -1) {
        perror("[QUARK-SDK] connection to daemon failed");
        close(quark_socket_fd);
        quark_socket_fd = -1;
        return -1;
    }

    pid_t pid = getpid();
    if (send_packet(CMD_REGISTER_GAME, &pid, sizeof(pid_t)) != 0) {
        (void)fprintf(stderr, "[QUARK-SDK] Failed to send game registration\n");
        close(quark_socket_fd);
        quark_socket_fd = -1;
        return -1;
    }

    // The daemon replies with [ok][is_testing_build][version:16][bpf_lsm_active] once it knows
    // whether Ring 0 (kernel module) protection was actually confirmed for our
    // PID -- a live daemon connection alone doesn't mean the kernel module is
    // loaded (see quark_daemon's CMD_REGISTER_GAME handler). Refuse to report
    // success, and refuse to let the caller continue, unless that's a
    // confirmed "yes".
    uint8_t ack[QUARK_REGISTER_ACK_SIZE];
    ssize_t n = read(quark_socket_fd, ack, sizeof(ack));
    if (n != (ssize_t)sizeof(ack) || ack[0] != 1) {
        (void)fprintf(stderr, "[QUARK-SDK] FATAL: kernel-level protection was not confirmed "
                         "(daemon is reachable, but Ring 0 registration failed -- is "
                         "quark_kernel.ko loaded, or refused because this looks like a VM?). "
                         "Refusing to continue unprotected.\n");
        close(quark_socket_fd);
        quark_socket_fd = -1;
        return -1;
    }

    quark_is_testing_build = ack[1] ? 1 : 0;
    memcpy(quark_kernel_version, &ack[2], sizeof(quark_kernel_version) - 1);
    quark_kernel_version[sizeof(quark_kernel_version) - 1] = '\0';
    quark_bpf_lsm_active = ack[18] ? 1 : 0;

    if (quark_is_testing_build) {
        (void)fprintf(stderr, "[QUARK-SDK] WARNING: kernel module reports this is a TESTING "
                         "build (VM check bypassed) -- not a substitute for real protection.\n");
    }

    if (!quark_bpf_lsm_active) {
        (void)fprintf(stderr, "[QUARK-SDK] WARNING: BPF-LSM hooks are not active for this process "
                         "(no gate on BPF tracing programs, no telemetry) -- kretprobe "
                         "protection only.\n");
    }

    printf("[QUARK-SDK] Successfully initialized and linked to Quark Daemon (PID: %d, "
           "kernel version: %s)\n", pid, quark_kernel_version);

    if (pthread_create(&quark_watchdog_thread, NULL, quark_watchdog_main, NULL) != 0) {
        perror("[QUARK-SDK] failed to start connection watchdog thread");
        // Non-fatal: we're still connected and registered, just without the
        // "refuse to continue if disconnected" guarantee.
    } else {
        pthread_detach(quark_watchdog_thread);
    }

    return 0;
}

int quark_sdk_register_var(void *address, uint32_t size, const char *name) {
    if (quark_socket_fd == -1) {
        return -1;
    }

    uint8_t payload[44];
    memset(payload, 0, sizeof(payload));

    uint64_t addr_val = (uint64_t)address;

    memcpy(&payload[0], &addr_val, 8);
    memcpy(&payload[8], &size, 4);

    // Copy up to 32 bytes for the variable name
    if (name) {
        strncpy((char *)&payload[12], name, 31);
    }

    if (send_packet(CMD_REGISTER_VAR, payload, 44) != 0) {
        (void)fprintf(stderr, "[QUARK-SDK] Failed to register variable '%s'\n", name ? name : "unknown");
        return -1;
    }

    return 0;
}

int quark_sdk_update_var(void *address, uint64_t new_value) {
    if (quark_socket_fd == -1) {
        return -1;
    }

    uint8_t payload[16];
    uint64_t addr_val = (uint64_t)address;

    memcpy(&payload[0], &addr_val, 8);
    memcpy(&payload[8], &new_value, 8);

    if (send_packet(CMD_UPDATE_VAR, payload, 16) != 0) {
        (void)fprintf(stderr, "[QUARK-SDK] Failed to send update for variable at %p\n", address);
        return -1;
    }

    return 0;
}

int quark_sdk_attest(const uint8_t *challenge, size_t challenge_len,
                     uint8_t *response, size_t response_size,
                     size_t *response_len) {
    uint8_t header[QUARK_ATTEST_REPLY_HEADER_SIZE];
    int ret = -1;

    if (response_len) {
        *response_len = 0;
    }
    if (!challenge || challenge_len != QUARK_CHALLENGE_SIZE || !response ||
        response_size < QUARK_RESPONSE_SIZE || !response_len) {
        return -1;
    }

    pthread_mutex_lock(&quark_io_mutex);
    if (quark_socket_fd == -1 ||
        send_packet_locked(CMD_ATTEST, challenge, (uint32_t)challenge_len) != 0 ||
        read_full_timeout(quark_socket_fd, header, sizeof(header), QUARK_ATTEST_TIMEOUT_MS) != 0) {
        (void)fprintf(stderr, "[QUARK-SDK] Attestation request to the daemon failed\n");
        goto out;
    }

    uint16_t len = quark_get_le16(&header[1]);
    if (header[0] != QUARK_ATTEST_STATUS_OK || len != QUARK_RESPONSE_SIZE) {
        // An error reply carries no body, so the stream stays in sync.
        (void)fprintf(stderr, "[QUARK-SDK] Daemon refused to attest (status %u)\n",
                      (unsigned int)header[0]);
        if (len != 0) {
            // Unknown framing: the connection can't be trusted to stay in sync.
            (void)fprintf(stderr, "[QUARK-SDK] Malformed attestation reply\n");
        }
        goto out;
    }
    if (read_full_timeout(quark_socket_fd, response, QUARK_RESPONSE_SIZE, QUARK_ATTEST_TIMEOUT_MS) != 0) {
        (void)fprintf(stderr, "[QUARK-SDK] Truncated attestation reply\n");
        goto out;
    }
    *response_len = QUARK_RESPONSE_SIZE;
    ret = 0;

out:
    pthread_mutex_unlock(&quark_io_mutex);
    return ret;
}

int quark_sdk_is_active(void) {
    pthread_mutex_lock(&quark_fd_mutex);
    int active = (quark_socket_fd != -1);
    pthread_mutex_unlock(&quark_fd_mutex);
    return active;
}

int quark_sdk_is_testing_build(void) {
    pthread_mutex_lock(&quark_fd_mutex);
    int active = (quark_socket_fd != -1);
    int testing = quark_is_testing_build;
    pthread_mutex_unlock(&quark_fd_mutex);
    return active ? testing : 0;
}

int quark_sdk_is_bpf_lsm_active(void) {
    pthread_mutex_lock(&quark_fd_mutex);
    int active = (quark_socket_fd != -1);
    int bpf = quark_bpf_lsm_active;
    pthread_mutex_unlock(&quark_fd_mutex);
    return active ? bpf : 0;
}

int quark_sdk_get_version(char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) {
        return -1;
    }

    pthread_mutex_lock(&quark_fd_mutex);
    int active = (quark_socket_fd != -1);
    if (active) {
        strncpy(buf, quark_kernel_version, buf_size - 1);
        buf[buf_size - 1] = '\0';
    }
    pthread_mutex_unlock(&quark_fd_mutex);

    if (!active) {
        buf[0] = '\0';
        return -1;
    }
    return 0;
}

void quark_sdk_close(void) {
    pthread_mutex_lock(&quark_fd_mutex);
    if (quark_socket_fd != -1) {
        close(quark_socket_fd);
        quark_socket_fd = -1;
        printf("[QUARK-SDK] Connection closed.\n");
    }
    pthread_mutex_unlock(&quark_fd_mutex);
}

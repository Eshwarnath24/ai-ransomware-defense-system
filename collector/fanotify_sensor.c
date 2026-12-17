/*
 * collector/fanotify_sensor.c
 * ===========================
 * Stage 1 — Linux Kernel-Level fanotify Sensor (Option B)
 *
 * Dual-descriptor architecture:
 *   1. FAN_CLASS_CONTENT (FAN_MARK_FILESYSTEM):
 *        Monitors FAN_OPEN_PERM and FAN_CLOSE_WRITE on the target mount
 *        (e.g. /mnt/user_home). Fast-paths self/BIRF PIDs with FAN_ALLOW,
 *        enforces immediate FAN_DENY on blocked malicious PIDs, and
 *        supports synchronous pre-open gating (--sync-perm) so Stage 10's
 *        JournalVault captures pre-write file bytes before FAN_ALLOW.
 *
 *   2. FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME_TARGET (FAN_MARK_FILESYSTEM):
 *        Monitors directory-entry mutations (FAN_CREATE, FAN_DELETE,
 *        FAN_RENAME) directly from kernel file handles so renames (.locked)
 *        and ransom-note creations are tracked with exact kernel PIDs.
 *
 * Protocol (stdout = JSON lines, stdin = control commands):
 *   Outbound JSON:
 *     {"seq":1,"pid":1234,"operation":"PRE_OPEN_PERM","file_path":"...","dest_path":null,"timestamp":...,"is_directory":false}
 *   Inbound commands:
 *     ALLOW <seq>
 *     DENY <seq>
 *     DENY_PID <pid>
 *     ALLOW_PID <pid>
 *     ADD_SAFE_PID <pid>
 *     QUIT
 *
 * Build:
 *   gcc -O2 -Wall -Wextra -o collector/fanotify_sensor collector/fanotify_sensor.c
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fanotify.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define EVENT_BUF_SIZE   (64 * 1024)
#define MAX_PID_SLOTS    1024
#define MAX_PENDING_PERM 512
#define CMD_BUF_SIZE     4096

typedef struct {
    uint64_t seq;
    int event_fd;
    pid_t pid;
    int64_t deadline_ms;
} PendingPerm;

static volatile sig_atomic_t g_running = 1;

static PendingPerm g_pending[MAX_PENDING_PERM];
static int g_pending_count = 0;

static int g_mount_fd = -1;
static int g_perm_fd = -1;
static int g_fid_fd = -1;

static int g_sync_perm = 0;
static int g_perm_timeout_ms = 200;
static char g_mount_path[PATH_MAX] = "/mnt/user_home";
static char g_vault_prefix[PATH_MAX] = "";

static pid_t g_safe_pids[MAX_PID_SLOTS];
static int g_num_safe_pids = 0;

static pid_t g_blocked_pids[MAX_PID_SLOTS];
static int g_num_blocked_pids = 0;

static uint64_t g_seq_counter = 0;
static char g_cmd_buf[CMD_BUF_SIZE];
static size_t g_cmd_len = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static int pid_in_list(const pid_t *arr, int count, pid_t pid) {
    for (int i = 0; i < count; i++) {
        if (arr[i] == pid) return 1;
    }
    return 0;
}

static void add_pid_to_list(pid_t *arr, int *count, pid_t pid) {
    if (pid <= 0 || pid_in_list(arr, *count, pid)) return;
    if (*count < MAX_PID_SLOTS) {
        arr[(*count)++] = pid;
    }
}

static void remove_pid_from_list(pid_t *arr, int *count, pid_t pid) {
    for (int i = 0; i < *count; i++) {
        if (arr[i] == pid) {
            arr[i] = arr[*count - 1];
            (*count)--;
            return;
        }
    }
}

static void print_json_escaped(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"' || c == '\\') {
                fputc('\\', out);
                fputc((int)c, out);
            } else if (c == '\n') {
                fputs("\\n", out);
            } else if (c == '\r') {
                fputs("\\r", out);
            } else if (c == '\t') {
                fputs("\\t", out);
            } else if (c < 0x20) {
                fprintf(out, "\\u%04x", c);
            } else {
                fputc((int)c, out);
            }
        }
    }
    fputc('"', out);
}

static void emit_event(
    uint64_t seq,
    pid_t pid,
    const char *operation,
    const char *file_path,
    const char *dest_path,
    int is_directory,
    const char *verdict_note
) {
    fprintf(stdout, "{\"seq\":%llu,\"pid\":%d,\"operation\":",
            (unsigned long long)seq, (int)pid);
    print_json_escaped(stdout, operation);
    fputs(",\"file_path\":", stdout);
    print_json_escaped(stdout, file_path ? file_path : "");
    fputs(",\"dest_path\":", stdout);
    if (dest_path && dest_path[0] != '\0') {
        print_json_escaped(stdout, dest_path);
    } else {
        fputs("null", stdout);
    }
    fprintf(stdout, ",\"timestamp\":%lld,\"is_directory\":%s",
            (long long)now_ms(), is_directory ? "true" : "false");
    if (verdict_note && verdict_note[0] != '\0') {
        fputs(",\"kernel_verdict\":", stdout);
        print_json_escaped(stdout, verdict_note);
    }
    fputs("}\n", stdout);
    fflush(stdout);
}

static int resolve_fd_path(int fd, char *out, size_t out_sz) {
    char proc_link[64];
    ssize_t len;
    if (fd < 0 || out_sz == 0) return -1;
    snprintf(proc_link, sizeof(proc_link), "/proc/self/fd/%d", fd);
    len = readlink(proc_link, out, out_sz - 1);
    if (len < 0) return -1;
    out[len] = '\0';
    return 0;
}

static int resolve_dfid_name_path(
    const struct fanotify_event_info_fid *fid,
    char *out,
    size_t out_sz
) {
    if (!fid || g_mount_fd < 0 || out_sz == 0) return -1;

    const struct file_handle *fh = (const struct file_handle *)fid->handle;
    const char *name = (const char *)(fid->handle + sizeof(struct file_handle) + fh->handle_bytes);

    int dir_fd = open_by_handle_at(g_mount_fd, (struct file_handle *)fh, O_PATH | O_NONBLOCK);
    if (dir_fd < 0) return -1;

    char dir_path[PATH_MAX];
    int rc = resolve_fd_path(dir_fd, dir_path, sizeof(dir_path));
    close(dir_fd);
    if (rc < 0) return -1;

    if (name && name[0] != '\0' && strcmp(name, ".") != 0) {
        size_t dlen = strlen(dir_path);
        size_t nlen = strlen(name);
        if (strcmp(dir_path, "/") == 0) {
            if (1 + nlen >= out_sz) return -1;
            out[0] = '/';
            memcpy(out + 1, name, nlen + 1);
        } else {
            if (dlen + 1 + nlen >= out_sz) return -1;
            memcpy(out, dir_path, dlen);
            out[dlen] = '/';
            memcpy(out + dlen + 1, name, nlen + 1);
        }
    } else {
        size_t dlen = strlen(dir_path);
        if (dlen >= out_sz) return -1;
        memcpy(out, dir_path, dlen + 1);
    }
    return 0;
}

static int is_vault_or_internal(const char *path) {
    if (!path || path[0] == '\0') return 0;
    if (g_vault_prefix[0] != '\0' && strncmp(path, g_vault_prefix, strlen(g_vault_prefix)) == 0) {
        return 1;
    }
    if (strstr(path, "/.restore_") != NULL || strstr(path, "/mitigation_vault/") != NULL) {
        return 1;
    }
    return 0;
}

static void send_fan_response(int fd, int event_fd, uint32_t response) {
    struct fanotify_response resp;
    resp.fd = event_fd;
    resp.response = response;
    ssize_t n = write(fd, &resp, sizeof(resp));
    (void)n;
}

static int resolve_pending_by_seq(uint64_t seq, uint32_t verdict) {
    for (int i = 0; i < g_pending_count; i++) {
        if (g_pending[i].seq == seq) {
            int efd = g_pending[i].event_fd;
            g_pending[i] = g_pending[g_pending_count - 1];
            g_pending_count--;
            send_fan_response(g_perm_fd, efd, verdict);
            if (efd >= 0) close(efd);
            return 1;
        }
    }
    return 0;
}

static void resolve_pending_by_pid(pid_t pid, uint32_t verdict) {
    for (int i = g_pending_count - 1; i >= 0; i--) {
        if (g_pending[i].pid == pid) {
            int efd = g_pending[i].event_fd;
            g_pending[i] = g_pending[g_pending_count - 1];
            g_pending_count--;
            send_fan_response(g_perm_fd, efd, verdict);
            if (efd >= 0) close(efd);
        }
    }
}

static void expire_pending_perms(int force_all) {
    int64_t now = now_ms();
    for (int i = g_pending_count - 1; i >= 0; i--) {
        if (force_all || now >= g_pending[i].deadline_ms) {
            int efd = g_pending[i].event_fd;
            g_pending[i] = g_pending[g_pending_count - 1];
            g_pending_count--;
            send_fan_response(g_perm_fd, efd, FAN_ALLOW);
            if (efd >= 0) close(efd);
        }
    }
}

static void apply_control_line(const char *line) {
    if (!line || line[0] == '\0') return;
    if (strncmp(line, "DENY_PID ", 9) == 0) {
        pid_t p = (pid_t)atoi(line + 9);
        add_pid_to_list(g_blocked_pids, &g_num_blocked_pids, p);
        resolve_pending_by_pid(p, FAN_DENY);
    } else if (strncmp(line, "ALLOW_PID ", 10) == 0) {
        pid_t p = (pid_t)atoi(line + 10);
        remove_pid_from_list(g_blocked_pids, &g_num_blocked_pids, p);
        resolve_pending_by_pid(p, FAN_ALLOW);
    } else if (strncmp(line, "ADD_SAFE_PID ", 13) == 0) {
        pid_t p = (pid_t)atoi(line + 13);
        add_pid_to_list(g_safe_pids, &g_num_safe_pids, p);
        resolve_pending_by_pid(p, FAN_ALLOW);
    } else if (strncmp(line, "ALLOW ", 6) == 0) {
        uint64_t seq = strtoull(line + 6, NULL, 10);
        resolve_pending_by_seq(seq, FAN_ALLOW);
    } else if (strncmp(line, "DENY ", 5) == 0) {
        uint64_t seq = strtoull(line + 5, NULL, 10);
        resolve_pending_by_seq(seq, FAN_DENY);
    } else if (strcmp(line, "QUIT") == 0) {
        g_running = 0;
    }
}

static void drain_stdin_commands(void) {
    char tmp[1024];
    while (1) {
        ssize_t n = read(STDIN_FILENO, tmp, sizeof(tmp));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; i++) {
            char c = tmp[i];
            if (c == '\n') {
                g_cmd_buf[g_cmd_len] = '\0';
                apply_control_line(g_cmd_buf);
                g_cmd_len = 0;
            } else if (c != '\r' && g_cmd_len + 1 < CMD_BUF_SIZE) {
                g_cmd_buf[g_cmd_len++] = c;
            }
        }
    }
}

static void process_perm_events(void) {
    char buf[EVENT_BUF_SIZE] __attribute__((aligned(8)));
    while (1) {
        ssize_t len = read(g_perm_fd, buf, sizeof(buf));
        if (len <= 0) {
            if (len < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                break;
            }
            break;
        }

        const struct fanotify_event_metadata *meta =
            (const struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(meta, len)) {
            if (meta->vers != FANOTIFY_METADATA_VERSION) {
                if (meta->fd >= 0) close(meta->fd);
                break;
            }

            char path_buf[PATH_MAX] = "";
            int is_dir = 0;
            int kept_fd = 0;
            if (meta->fd >= 0) {
                if (resolve_fd_path(meta->fd, path_buf, sizeof(path_buf)) == 0) {
                    struct stat st;
                    if (fstat(meta->fd, &st) == 0 && S_ISDIR(st.st_mode)) {
                        is_dir = 1;
                    }
                }
            }

            drain_stdin_commands();

            if (meta->mask & FAN_OPEN_PERM) {
                int is_safe = pid_in_list(g_safe_pids, g_num_safe_pids, meta->pid);
                int is_blocked = pid_in_list(g_blocked_pids, g_num_blocked_pids, meta->pid);

                if (is_safe || is_dir || is_vault_or_internal(path_buf)) {
                    send_fan_response(g_perm_fd, meta->fd, FAN_ALLOW);
                } else if (is_blocked) {
                    send_fan_response(g_perm_fd, meta->fd, FAN_DENY);
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "OPEN_PERM_DENIED", path_buf, NULL, 0, "FAN_DENY");
                } else if (g_sync_perm && meta->fd >= 0 && g_pending_count < MAX_PENDING_PERM) {
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "PRE_OPEN_PERM", path_buf, NULL, 0, NULL);
                    g_pending[g_pending_count].seq = seq;
                    g_pending[g_pending_count].event_fd = meta->fd;
                    g_pending[g_pending_count].pid = meta->pid;
                    g_pending[g_pending_count].deadline_ms = now_ms() + g_perm_timeout_ms;
                    g_pending_count++;
                    kept_fd = 1;
                } else {
                    send_fan_response(g_perm_fd, meta->fd, FAN_ALLOW);
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "OPEN_PERM", path_buf, NULL, 0, "FAN_ALLOW");
                }
            }

            if ((meta->mask & FAN_CLOSE_WRITE) && !is_dir) {
                if (!pid_in_list(g_safe_pids, g_num_safe_pids, meta->pid) && !is_vault_or_internal(path_buf)) {
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "modified", path_buf, NULL, 0, NULL);
                }
            }

            if (meta->fd >= 0 && !kept_fd) {
                close(meta->fd);
            }
            meta = FAN_EVENT_NEXT(meta, len);
        }
    }
}

static void process_fid_events(void) {
    char buf[EVENT_BUF_SIZE] __attribute__((aligned(8)));
    while (1) {
        ssize_t len = read(g_fid_fd, buf, sizeof(buf));
        if (len <= 0) break;

        const struct fanotify_event_metadata *meta =
            (const struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(meta, len)) {
            if (meta->vers != FANOTIFY_METADATA_VERSION) break;
            if (pid_in_list(g_safe_pids, g_num_safe_pids, meta->pid)) {
                meta = FAN_EVENT_NEXT(meta, len);
                continue;
            }

            char src_path[PATH_MAX] = "";
            char dst_path[PATH_MAX] = "";
            int has_src = 0;
            int has_dst = 0;
            int is_dir = (meta->mask & FAN_ONDIR) ? 1 : 0;

            const char *info_ptr = (const char *)meta + meta->event_len;
            const char *rec_ptr = (const char *)meta + sizeof(struct fanotify_event_metadata);
            while (rec_ptr + sizeof(struct fanotify_event_info_header) <= info_ptr) {
                const struct fanotify_event_info_header *hdr =
                    (const struct fanotify_event_info_header *)rec_ptr;
                if (hdr->len == 0 || rec_ptr + hdr->len > info_ptr) break;

                if (hdr->info_type == FAN_EVENT_INFO_TYPE_DFID_NAME) {
                    const struct fanotify_event_info_fid *fid =
                        (const struct fanotify_event_info_fid *)rec_ptr;
                    if (resolve_dfid_name_path(fid, src_path, sizeof(src_path)) == 0) {
                        has_src = 1;
                    }
                } else if (hdr->info_type == FAN_EVENT_INFO_TYPE_OLD_DFID_NAME) {
                    const struct fanotify_event_info_fid *fid =
                        (const struct fanotify_event_info_fid *)rec_ptr;
                    if (resolve_dfid_name_path(fid, src_path, sizeof(src_path)) == 0) {
                        has_src = 1;
                    }
                } else if (hdr->info_type == FAN_EVENT_INFO_TYPE_NEW_DFID_NAME) {
                    const struct fanotify_event_info_fid *fid =
                        (const struct fanotify_event_info_fid *)rec_ptr;
                    if (resolve_dfid_name_path(fid, dst_path, sizeof(dst_path)) == 0) {
                        has_dst = 1;
                    }
                }
                rec_ptr += hdr->len;
            }

            if (has_src && !is_vault_or_internal(src_path)) {
                if (meta->mask & FAN_RENAME) {
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "moved", src_path, has_dst ? dst_path : NULL, is_dir, NULL);
                } else if (meta->mask & FAN_CREATE) {
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "created", src_path, NULL, is_dir, NULL);
                } else if (meta->mask & FAN_DELETE) {
                    uint64_t seq = ++g_seq_counter;
                    emit_event(seq, meta->pid, "deleted", src_path, NULL, is_dir, NULL);
                }
            }

            meta = FAN_EVENT_NEXT(meta, len);
        }
    }
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s --mount <path> [--allow-pid <pid>]... [--sync-perm] "
        "[--perm-timeout-ms <ms>] [--vault-dir <path>]\n",
        prog);
}

int main(int argc, char **argv) {
    add_pid_to_list(g_safe_pids, &g_num_safe_pids, getpid());

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mount") == 0 && i + 1 < argc) {
            snprintf(g_mount_path, sizeof(g_mount_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--allow-pid") == 0 && i + 1 < argc) {
            add_pid_to_list(g_safe_pids, &g_num_safe_pids, (pid_t)atoi(argv[++i]));
        } else if (strcmp(argv[i], "--sync-perm") == 0) {
            g_sync_perm = 1;
        } else if (strcmp(argv[i], "--perm-timeout-ms") == 0 && i + 1 < argc) {
            g_perm_timeout_ms = atoi(argv[++i]);
            if (g_perm_timeout_ms < 10) g_perm_timeout_ms = 10;
        } else if (strcmp(argv[i], "--vault-dir") == 0 && i + 1 < argc) {
            snprintf(g_vault_prefix, sizeof(g_vault_prefix), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    int stdin_flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (stdin_flags >= 0) {
        fcntl(STDIN_FILENO, F_SETFL, stdin_flags | O_NONBLOCK);
    }

    g_mount_fd = open(g_mount_path, O_RDONLY | O_DIRECTORY);
    if (g_mount_fd < 0) {
        fprintf(stderr, "[fanotify_sensor] Cannot open mount %s: %s\n",
                g_mount_path, strerror(errno));
        return 1;
    }

    g_perm_fd = fanotify_init(
        FAN_CLOEXEC | FAN_CLASS_CONTENT | FAN_NONBLOCK,
        O_RDONLY | O_LARGEFILE
    );
    if (g_perm_fd < 0) {
        fprintf(stderr, "[fanotify_sensor] fanotify_init(FAN_CLASS_CONTENT) failed: %s "
                "(requires CAP_SYS_ADMIN/root)\n", strerror(errno));
        close(g_mount_fd);
        return 2;
    }

    if (fanotify_mark(
            g_perm_fd,
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_OPEN_PERM | FAN_CLOSE_WRITE,
            AT_FDCWD,
            g_mount_path) < 0) {
        fprintf(stderr, "[fanotify_sensor] fanotify_mark(perm) on %s failed: %s\n",
                g_mount_path, strerror(errno));
        close(g_perm_fd);
        close(g_mount_fd);
        return 3;
    }

    g_fid_fd = fanotify_init(
        FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME_TARGET | FAN_NONBLOCK,
        O_RDONLY
    );
    if (g_fid_fd < 0) {
        g_fid_fd = fanotify_init(
            FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME | FAN_NONBLOCK,
            O_RDONLY
        );
    }
    if (g_fid_fd >= 0) {
        if (fanotify_mark(
                g_fid_fd,
                FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                FAN_CREATE | FAN_DELETE | FAN_RENAME | FAN_ONDIR,
                AT_FDCWD,
                g_mount_path) < 0) {
            fprintf(stderr, "[fanotify_sensor] Warning: fanotify_mark(fid) failed: %s\n",
                    strerror(errno));
            close(g_fid_fd);
            g_fid_fd = -1;
        }
    }

    emit_event(0, getpid(), "SENSOR_READY", g_mount_path, NULL, 1,
               g_sync_perm ? "SYNC_PERM" : "ASYNC_PERM");

    while (g_running) {
        struct pollfd fds[3];
        int nfds = 0;

        fds[nfds].fd = g_perm_fd;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        int perm_idx = nfds++;

        int fid_idx = -1;
        if (g_fid_fd >= 0) {
            fds[nfds].fd = g_fid_fd;
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            fid_idx = nfds++;
        }

        fds[nfds].fd = STDIN_FILENO;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        int stdin_idx = nfds++;

        int poll_ms = (g_pending_count > 0) ? 10 : 250;
        int rc = poll(fds, (nfds_t)nfds, poll_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (fds[stdin_idx].revents & POLLIN) {
            drain_stdin_commands();
        }
        if (fds[stdin_idx].revents & POLLHUP) {
            break;
        }
        if (fds[perm_idx].revents & POLLIN) {
            process_perm_events();
        }
        if (fid_idx >= 0 && (fds[fid_idx].revents & POLLIN)) {
            process_fid_events();
        }
        if (g_pending_count > 0) {
            expire_pending_perms(0);
        }
    }

    expire_pending_perms(1);
    if (g_fid_fd >= 0) close(g_fid_fd);
    if (g_perm_fd >= 0) close(g_perm_fd);
    if (g_mount_fd >= 0) close(g_mount_fd);
    return 0;
}

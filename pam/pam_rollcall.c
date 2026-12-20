// SPDX-License-Identifier: AGPL-3.0-only
/* Minimal lifecycle bridge; optional bounded token request on open only. */
#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define DEFAULT_SOCKET "/run/rollcall/pam-hint.sock"

void rollcall_login_notice(pam_handle_t *, int, int, const char **);

static void notify(int argc, const char **argv, char event)
{
    struct sockaddr_un address = {0};
    const char *path = DEFAULT_SOCKET;
    size_t length;
    int fd;

    /* Only a privileged login service may send a hint. The reporter also
     * checks kernel-supplied credentials for every received datagram. */
    if (getuid() != 0 || geteuid() != 0)
        return;
    int seen = 0, notice = 0, timeout = 0;
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv == NULL ? NULL : argv[i];
        if (arg == NULL)
            return;
        if (strncmp(arg, "socket=", 7) == 0 && !seen) {
            path = arg + 7;
            seen = 1;
        } else if (strncmp(arg, "notice_socket=", 14) == 0 && !notice)
            notice = 1;
        else if (strncmp(arg, "timeout_ms=", 11) == 0 && !timeout)
            timeout = 1;
        else
            return;
    }

    length = strnlen(path, sizeof(address.sun_path));
    if (path[0] != '/' || length >= sizeof(address.sun_path))
        return;
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, path, length + 1);

    fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    /* A full or absent listener, interruption, or policy denial loses only
     * a hint. Never retry, wait for an acknowledgment, or block logout. */
    (void)sendto(fd, &event, 1, MSG_DONTWAIT | MSG_NOSIGNAL,
                 (const struct sockaddr *)&address,
                 (socklen_t)(offsetof(struct sockaddr_un, sun_path) + length + 1));
    (void)close(fd);
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags,
                                  int argc, const char **argv)
{
    notify(argc, argv, 'O');
    rollcall_login_notice(pamh, flags, argc, argv);
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags,
                                   int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    notify(argc, argv, 'C');
    return PAM_SUCCESS;
}

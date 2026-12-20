// SPDX-License-Identifier: AGPL-3.0-only
/* Minimal lifecycle bridge. No identity assertion, network request, fork,
 * NSS lookup, Python embedding, conversation, or session mutation. */
#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define DEFAULT_SOCKET "/run/rollcall/pam-hint.sock"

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
    if (argc == 1 && argv != NULL && argv[0] != NULL &&
        strncmp(argv[0], "socket=", 7) == 0)
        path = argv[0] + 7;
    else if (argc != 0)
        return;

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
    (void)pamh;
    (void)flags;
    notify(argc, argv, 'O');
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

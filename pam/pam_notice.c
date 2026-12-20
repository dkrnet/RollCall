// SPDX-License-Identifier: AGPL-3.0-only
/* Bounded local token request. No session text crosses PAM or its environment. */
#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <security/pam_appl.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define TOKEN_VAR "ROLLCALL_LOGIN_TOKEN"
#define GRAPHICAL_VAR "ROLLCALL_GRAPHICAL_TOKEN"
#define TOKEN_LEN 64
#define DEFAULT_MS 1500 /* reserve 500 ms for the deferred terminal helper */

static int64_t now_ms(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
        return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int remaining(int64_t end)
{
    int64_t now = now_ms();
    return now < 0 || now >= end ? 0 : (int)(end - now);
}

static int ready(int fd, short events, int64_t end)
{
    struct pollfd p = { .fd = fd, .events = events };
    int ms, r;
    while ((ms = remaining(end)) > 0) {
        r = poll(&p, 1, ms);
        if (r < 0 && errno == EINTR)
            continue;
        return r > 0 && (p.revents & (events | POLLHUP)) &&
               !(p.revents & (POLLERR | POLLNVAL)) && remaining(end) > 0;
    }
    return 0;
}

static int transfer(int fd, unsigned char *buf, size_t len, int receiving, int64_t end)
{
    size_t offset = 0;
    ssize_t n;
    while (offset < len && ready(fd, receiving ? POLLIN : POLLOUT, end)) {
        if (receiving)
            n = recv(fd, buf + offset, len - offset, MSG_DONTWAIT);
        else
            n = send(fd, buf + offset, len - offset, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (n <= 0)
            return 0;
        offset += (size_t)n;
    }
    return offset == len && remaining(end) > 0;
}

static int timeout_value(const char *s)
{
    int value = 0;
    size_t n = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9' || ++n > 5)
            return 0;
        value = value * 10 + (*s - '0');
    }
    return value > 0 && value <= 60000 ? value : 0;
}

void rollcall_login_notice(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *path = NULL, *name, *service, *token_var;
    const char *failure = "unavailable:socket";
    const void *item = NULL;
    int timeout = DEFAULT_MS, seen_timeout = 0, fd = -1, ms, error = 0;
    int64_t end;
    size_t length, i, prefix;
    int graphical = 0;
    struct sockaddr_un address = {0};
    struct ucred peer;
    socklen_t peerlen = sizeof(peer), errlen = sizeof(error);
    unsigned char request[6 + 256], token[TOKEN_LEN];
    char environment[sizeof(GRAPHICAL_VAR) + TOKEN_LEN + 1];

    if (pamh == NULL || getuid() != 0 || geteuid() != 0 || (flags & PAM_SILENT))
        return;
    for (int j = 0; j < argc; ++j) {
        const char *arg = argv == NULL ? NULL : argv[j];
        if (arg == NULL)
            return;
        if (strncmp(arg, "notice_socket=", 14) == 0 && path == NULL)
            path = arg + 14;
        else if (strncmp(arg, "timeout_ms=", 11) == 0 && !seen_timeout) {
            timeout = timeout_value(arg + 11);
            seen_timeout = 1;
        } else if (strncmp(arg, "socket=", 7) != 0)
            return;
    }
    if (path == NULL || path[0] != '/' || timeout == 0 ||
        strnlen(path, sizeof(address.sun_path)) >= sizeof(address.sun_path))
        return;
    end = now_ms();
    if (end < 0)
        return;
    end += timeout;
    if (pam_get_item(pamh, PAM_SERVICE, &item) != PAM_SUCCESS || item == NULL)
        return;
    service = item;
    if (strcmp(service, "login") == 0 || strcmp(service, "sshd") == 0)
        token_var = TOKEN_VAR;
    else if (strcmp(service, "gdm-password") == 0 ||
             strcmp(service, "xrdp-sesman") == 0 || strcmp(service, "xrdp") == 0) {
        token_var = GRAPHICAL_VAR;
        graphical = 1;
    } else
        return;
    /* Overwrite any pre-existing value; this marker discloses no session data. */
    prefix = strlen(token_var);
    memcpy(environment, token_var, prefix);
    memcpy(environment + prefix, "=unavailable:identity", sizeof("=unavailable:identity"));
    if (pam_putenv(pamh, environment) != PAM_SUCCESS)
        return;
    if (pam_get_item(pamh, PAM_USER, &item) != PAM_SUCCESS || item == NULL)
        return;
    name = item;
    length = strnlen(name, 257);
    if (length == 0 || length > 256)
        return;

    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, path, strlen(path) + 1);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        goto done;
    if (connect(fd, (struct sockaddr *)&address,
                (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1)) != 0) {
        if (errno != EINPROGRESS || !ready(fd, POLLOUT, end) ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &errlen) != 0 || error != 0)
            goto done;
    }
    failure = "unavailable:peer";
    /* Do not disclose PAM_USER to a socket impersonator. */
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peerlen) != 0 ||
        peerlen != sizeof(peer) || peer.uid != 0 || peer.pid <= 0)
        goto done;
    failure = "unavailable:handoff";
    ms = remaining(end);
    if (ms == 0)
        goto done;
    request[0] = (unsigned char)((length >> 8) | (graphical ? 0x80 : 0));
    request[1] = (unsigned char)length;
    request[2] = (unsigned char)((unsigned)ms >> 24);
    request[3] = (unsigned char)((unsigned)ms >> 16);
    request[4] = (unsigned char)((unsigned)ms >> 8);
    request[5] = (unsigned char)ms;
    memcpy(request + 6, name, length);
    if (!transfer(fd, request, 6 + length, 0, end) ||
        !transfer(fd, token, sizeof(token), 1, end))
        goto done;
    for (i = 0; i < sizeof(token); ++i)
        if (!((token[i] >= '0' && token[i] <= '9') ||
              (token[i] >= 'a' && token[i] <= 'f')))
            goto done;
    if (remaining(end) > 0) {
        environment[prefix] = '=';
        memcpy(environment + prefix + 1, token, sizeof(token));
        environment[prefix + 1 + sizeof(token)] = '\0';
        if (pam_putenv(pamh, environment) == PAM_SUCCESS)
            failure = NULL;
    }
done:
    if (failure != NULL) {
        environment[prefix] = '=';
        /* All failure values above are fixed short strings; no PII or errno. */
        memcpy(environment + prefix + 1, failure, strlen(failure) + 1);
        (void)pam_putenv(pamh, environment);
    }
    if (fd >= 0)
        (void)close(fd);
}

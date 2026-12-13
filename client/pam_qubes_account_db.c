/*
 * The Qubes OS Project, http://www.qubes-os.org
 *
 * Copyright (C) 2026  Frédéric Pierret <frederic@invisiblethingslab.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 */

#define _GNU_SOURCE 1

#include <errno.h>
#include <pwd.h>
#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <security/pam_modutil.h>

#ifndef AGENT_SOCKET
#define AGENT_SOCKET "/run/qubes-account-db.sock"
#endif

#define UID_MIN 1000
#define UID_NOBODY 65534
#define MAX_ANSWER 64

static bool regular_account(pam_handle_t *pamh, const char *user)
{
    const struct passwd *pw = pam_modutil_getpwnam(pamh, user);

    return pw != NULL && pw->pw_uid >= UID_MIN && pw->pw_uid < UID_NOBODY;
}

static bool write_all(int fd, const char *data, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, data, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        data += n;
        len -= (size_t)n;
    }
    return true;
}

/* Send NUL terminated fields to the agent, read its one line answer */
static int ask_agent(pam_handle_t *pamh, const char *const *fields,
                     size_t count, char *answer, size_t size)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    struct ucred cred;
    socklen_t cred_size = sizeof(cred);
    size_t len = 0;
    int rc = PAM_AUTHINFO_UNAVAIL;
    int s;

    _Static_assert(sizeof(AGENT_SOCKET) <= sizeof(addr.sun_path),
                   "socket path too long");
    memcpy(addr.sun_path, AGENT_SOCKET, sizeof(AGENT_SOCKET));
    s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        pam_syslog(pamh, LOG_ERR, "Failed to create socket: %m");
        return PAM_AUTHINFO_UNAVAIL;
    }
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        pam_syslog(pamh, LOG_ERR, "Failed to connect to '%s': %m",
                   AGENT_SOCKET);
        goto out;
    }
    if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cred, &cred_size) != 0 ||
        cred_size != sizeof(cred) || cred.uid != 0) {
        pam_syslog(pamh, LOG_CRIT, "Invalid owner of '%s'", AGENT_SOCKET);
        goto out;
    }
    for (size_t i = 0; i < count; i++) {
        if (!write_all(s, fields[i], strlen(fields[i]) + 1)) {
            pam_syslog(pamh, LOG_ERR, "Failed to write to the agent: %m");
            goto out;
        }
    }
    shutdown(s, SHUT_WR);
    while (len < size - 1) {
        ssize_t n = read(s, answer + len, size - 1 - len);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        len += (size_t)n;
    }
    answer[len] = '\0';
    answer[strcspn(answer, "\n")] = '\0';
    rc = PAM_SUCCESS;
out:
    close(s);
    return rc;
}

/* PAM_SUCCESS when the server checks this account, else PAM_IGNORE */
static int checked_account(pam_handle_t *pamh, const char **user)
{
    const char *fields[2];
    char answer[MAX_ANSWER];

    if (pam_get_user(pamh, user, NULL) != PAM_SUCCESS || *user == NULL ||
        **user == '\0')
        return PAM_USER_UNKNOWN;
    /* Root and the system accounts keep the stock stack */
    if (!regular_account(pamh, *user))
        return PAM_IGNORE;
    fields[0] = "has";
    fields[1] = *user;
    if (ask_agent(pamh, fields, 2, answer, sizeof(answer)) != PAM_SUCCESS)
        return PAM_IGNORE;
    return strcmp(answer, "yes") == 0 ? PAM_SUCCESS : PAM_IGNORE;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc,
                        const char **argv)
{
    const char *fields[3];
    const char *user = NULL;
    const char *password = NULL;
    char answer[MAX_ANSWER];
    int rc;

    (void)flags;
    (void)argc;
    (void)argv;
    rc = checked_account(pamh, &user);
    if (rc != PAM_SUCCESS)
        return rc;
    rc = pam_get_authtok(pamh, PAM_AUTHTOK, &password, NULL);
    if (rc != PAM_SUCCESS)
        return rc;
    fields[0] = "check";
    fields[1] = user;
    fields[2] = password;
    if (ask_agent(pamh, fields, 3, answer, sizeof(answer)) != PAM_SUCCESS)
        return PAM_AUTHINFO_UNAVAIL;
    if (strcmp(answer, "ok") == 0)
        return PAM_SUCCESS;
    if (strcmp(answer, "refused") == 0)
        return PAM_AUTH_ERR;
    return PAM_AUTHINFO_UNAVAIL;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc,
                   const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}

/* The new password, as read by a module before this one or asked for */
static int new_password(pam_handle_t *pamh, const char **new)
{
    const void *item = NULL;

    if (pam_get_item(pamh, PAM_AUTHTOK, &item) == PAM_SUCCESS && item) {
        *new = item;
        return PAM_SUCCESS;
    }
    return pam_get_authtok(pamh, PAM_AUTHTOK, new, NULL);
}

int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc,
                     const char **argv)
{
    const char *fields[4];
    const char *user = NULL;
    const char *old = NULL;
    const char *new = NULL;
    char answer[MAX_ANSWER];
    bool stock_authtok = false;
    int rc;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "stock_authtok") == 0)
            stock_authtok = true;
        else
            pam_syslog(pamh, LOG_ERR, "Unknown option '%s'", argv[i]);
    }
    rc = checked_account(pamh, &user);
    /* Stock modules after this one may expect the new password */
    if (rc == PAM_IGNORE && stock_authtok && (flags & PAM_UPDATE_AUTHTOK)) {
        rc = new_password(pamh, &new);
        return rc == PAM_SUCCESS ? PAM_IGNORE : rc;
    }
    if (rc != PAM_SUCCESS)
        return rc;
    /* The server wants the current password, even from root */
    rc = pam_get_authtok(pamh, PAM_OLDAUTHTOK, &old, NULL);
    if (rc != PAM_SUCCESS)
        return rc;
    if (flags & PAM_PRELIM_CHECK)
        return PAM_SUCCESS;
    rc = new_password(pamh, &new);
    if (rc != PAM_SUCCESS)
        return rc;
    fields[0] = "change";
    fields[1] = user;
    fields[2] = old;
    fields[3] = new;
    if (ask_agent(pamh, fields, 4, answer, sizeof(answer)) != PAM_SUCCESS)
        return PAM_AUTHTOK_ERR;
    if (strcmp(answer, "changed") == 0)
        return PAM_SUCCESS;
    if (strcmp(answer, "refused") == 0) {
        pam_error(pamh, "The current password is wrong.");
        return PAM_AUTH_ERR;
    }
    if (strcmp(answer, "weak") == 0) {
        pam_error(pamh, "The account server refused the new password.");
        return PAM_AUTHTOK_ERR;
    }
    if (strcmp(answer, "denied") == 0) {
        pam_error(pamh, "Changing this password here is not allowed.");
        return PAM_PERM_DENIED;
    }
    return PAM_AUTHTOK_ERR;
}

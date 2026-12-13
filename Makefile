#
# The Qubes OS Project, http://www.qubes-os.org
#
# Copyright (C) 2026  Frédéric Pierret <frederic@invisiblethingslab.com>
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
#

LIBDIR ?= /usr/lib
SYSCONFDIR ?= /etc
UNITDIR ?= /usr/lib/systemd/system
PRESETDIR ?= /usr/lib/systemd/system-preset
PYTHON ?= /usr/bin/python3
QUBESLIBDIR = $(LIBDIR)/qubes
AUTHSELECTDIR ?= /usr/share/authselect
CC ?= gcc
CFLAGS ?= -O2 -g
ifneq ($(DEB_HOST_MULTIARCH),)
  PAMMODDIR ?= /usr/lib/$(DEB_HOST_MULTIARCH)/security
else
  PAMMODDIR ?= /usr/lib64/security
endif

build: client/pam_qubes_account_db.so

client/pam_qubes_account_db.so: client/pam_qubes_account_db.c
	$(CC) -Wall -Wextra -Werror -fPIC -shared $(CFLAGS) $(LDFLAGS) \
		-o $@ $< -lpam

# The PAM module and its agent, inert until dom0 binds the qube
install-client: build
	install -D -m 0755 client/pam_qubes_account_db.so \
		$(DESTDIR)$(PAMMODDIR)/pam_qubes_account_db.so
	install -D -m 0755 client/qubes-account-db-agent \
		$(DESTDIR)$(QUBESLIBDIR)/qubes-account-db-agent
	install -D -m 0644 client/qubes-account-db.pam \
		$(DESTDIR)$(SYSCONFDIR)/pam.d/qubes-account-db
	install -D -m 0644 -t $(DESTDIR)$(UNITDIR) \
		client/qubes-account-db-agent.socket \
		client/qubes-account-db-agent@.service
	install -D -m 0644 client/75-qubes-account-db-client.preset \
		$(DESTDIR)$(PRESETDIR)/75-qubes-account-db-client.preset

# Fedora: SELinux policy letting the logins reach the agent
build-selinux:
	$(MAKE) -C selinux -f /usr/share/selinux/devel/Makefile qubes-account-db.pp

install-selinux:
	install -D -m 0644 selinux/qubes-account-db.pp \
		$(DESTDIR)/usr/share/selinux/packages/qubes-account-db.pp

# Fedora: in the system stack of every authselect profile
install-client-authselect:
	sh client/authselect-vendor $(AUTHSELECTDIR)/default \
		$(DESTDIR)$(AUTHSELECTDIR)/vendor

# dom0 and server qubes: qubes.CheckPassword and qubes.ChangePassword
install-server:
	install -D -m 0755 server/qubes-check-password \
		$(DESTDIR)$(QUBESLIBDIR)/qubes-check-password
	install -D -m 0644 server/qubes-check-password.pam \
		$(DESTDIR)$(SYSCONFDIR)/pam.d/qubes-check-password
	install -D -m 0644 server/qubes-check-password.conf \
		$(DESTDIR)$(SYSCONFDIR)/security/qubes-check-password.conf
	install -D -m 0644 -t $(DESTDIR)$(UNITDIR) \
		server/qubes-check-password.socket \
		server/qubes-check-password@.service
	install -D -m 0644 server/75-qubes-account-db.preset \
		$(DESTDIR)$(PRESETDIR)/75-qubes-account-db.preset
	install -d $(DESTDIR)$(SYSCONFDIR)/qubes-rpc
	ln -sf ../../run/qubes-check-password.sock \
		$(DESTDIR)$(SYSCONFDIR)/qubes-rpc/qubes.CheckPassword
	ln -sf ../../run/qubes-check-password.sock \
		$(DESTDIR)$(SYSCONFDIR)/qubes-rpc/qubes.ChangePassword

install-dom0:
	install -D -m 0664 dom0/90-default-check-password.policy \
		$(DESTDIR)$(SYSCONFDIR)/qubes/policy.d/90-default-check-password.policy

install-vm: install-client install-server

clean:
	rm -rf pkgs client/pam_qubes_account_db.so selinux/tmp selinux/*.pp
	find . -name __pycache__ -prune -exec rm -rf {} +

.PHONY: build build-selinux install-selinux install-client install-client-authselect install-server install-dom0 install-vm clean

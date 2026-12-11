/* LAPIS control plane shared definitions.
 * Runtime paths default to /run/lapis (writeable by root, tmpfs, cleared on reboot) so that the
 * daemon works without installation.  Production deployments use --control-socket, --config, and
 * --audit to override these to /run/lapis, /var/lib/lapis, and /var/log/lapis respectively, as
 * documented in deploy/systemd/lapisd.service and docs/CONTROL-PLANE.md.
 *
 * Security note: /tmp is world-writable with sticky bit (POSIX.1-2017 §sys/stat.h).  Avoid using
 * /tmp for the socket or config in any environment where other users share the host.  The daemon
 * refuses connections from non-root peers (SO_PEERCRED uid check), but the socket inode itself
 * should still be under a root-owned directory to prevent symlink attacks. */
#ifndef LAPIS_CONTROL_H
#define LAPIS_CONTROL_H

/* Default to /run/lapis (created by systemd RuntimeDirectory= or by the install target).
 * Override with --control-socket, --config, --audit when running outside the service. */
#define LAPIS_CTL_DEFAULT_SOCKET "/run/lapis/lapisd.sock"
#if defined(LAPIS_ENABLE_PROPOSAL) && !LAPIS_ENABLE_PROPOSAL
#define LAPIS_CTL_DEFAULT_CONFIG "/run/lapis/lapisd-production" LAPIS_CONFIG_ABI_SUFFIX ".conf"
#else
#define LAPIS_CTL_DEFAULT_CONFIG "/run/lapis/lapisd" LAPIS_CONFIG_ABI_SUFFIX ".conf"
#endif
#define LAPIS_CTL_DEFAULT_AUDIT  "/run/lapis/lapisd.audit"

/* Maximum byte length of one newline-terminated control command or response line. */
#define LAPIS_CTL_MAX_LINE     2048
/* Maximum byte length of a single response (GET config returns multiple class lines). */
#define LAPIS_CTL_MAX_RESPONSE 32768
/* Bulk SCM_RIGHTS memfd transfer limits (Fase 2.5). */
#define LAPIS_CTL_BULK_THRESHOLD 32768U
#define LAPIS_CTL_MAX_BULK_BYTES (4U * 1024U * 1024U)

/* Default confirmed-commit timeout (seconds) if COMMIT is called without an explicit value.
 * Mirrors the NETCONF confirmed-commit concept (RFC 6241 §8.4): if CONFIRM is not received
 * within this window — or if the host crashes/reboots before CONFIRM — the daemon reverts
 * to the last confirmed configuration automatically. */
#define LAPIS_CTL_DEFAULT_CONFIRM_S 30

/* Maximum idle time (seconds) a connected control-plane client may sit without sending a
 * newline-terminated command before the daemon closes it to prevent head-of-line blocking. */
#define LAPIS_CTL_CLIENT_IDLE_S     5

#endif

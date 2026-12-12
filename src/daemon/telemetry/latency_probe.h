/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Passive eBPF RTT histogram reader (RFC 2681 / RFC 6298) and optional
 * active synthetic service probe (RFC 2681 / RFC 6703 / RFC 8085, default OFF). */
#ifndef LAPIS_USER_LATENCY_PROBE_H
#define LAPIS_USER_LATENCY_PROBE_H

#include <stddef.h>

#define LAPIS_LAT_HIST_BUCKETS 10U

/* Called once per window (~1s) from emit_verdict() to snapshot passive BPF lat_hist deltas. */
void latency_passive_tick(void);

/* Restore persisted active probe settings (if present) on daemon startup. */
void latency_probe_restore_persisted(void);

/* Configure live-runtime active probe (default OFF) and persist state. Returns 0 on success, -1 on error. */
int latency_probe_configure(int enable, unsigned interval_ms, unsigned timeout_ms,
                            char *why, size_t why_sz);

/* Stop active probe worker cleanly on daemon shutdown (does not clear persisted state). */
void latency_probe_stop(void);

/* Format responses for GET latency, GET latency-history [src], and PROBE status. */
void latency_format_summary(char *out, size_t out_sz);
void latency_format_history(const char *src, char *out, size_t out_sz);
void latency_probe_format_status(char *out, size_t out_sz);

#endif /* LAPIS_USER_LATENCY_PROBE_H */

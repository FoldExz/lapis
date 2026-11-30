#ifndef LAPIS_V3_CAPTURE_FIXTURE_H
#define LAPIS_V3_CAPTURE_FIXTURE_H

struct v3_fixture_out {
	FILE *pcap[2], *events;
};

static FILE *v3_fixture_file(const char *dir, const char *name)
{
	char path[4096];
	if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)) exit(2);
	FILE *file = fopen(path, "wb");
	if (!file) { perror(path); exit(2); }
	return file;
}

static void v3_fixture_packet(FILE *file, const struct frame *frame, __u64 stamp)
{
	if (!file) return;
	__u32 header[] = {stamp / L_NS, stamp % L_NS, frame->n, frame->n};
	if (fwrite(header, sizeof(header), 1, file) != 1 ||
	    fwrite(frame->b, frame->n, 1, file) != 1) { perror("fixture PCAP"); exit(2); }
}

static void v3_fixture_begin(struct v3_fixture_out *out, const char *dir, __u64 start)
{
	if (!dir) return;
	out->events = v3_fixture_file(dir, "events.jsonl");
	out->pcap[0] = v3_fixture_file(dir, "ingress.pcap");
	out->pcap[1] = v3_fixture_file(dir, "reverse.pcap");
	const struct {
		__u32 magic;
		__u16 major, minor;
		__u32 tz, accuracy, snaplen, linktype;
	} header = {0xa1b23c4d, 2, 4, 0, 0, 65535, 1};
	struct frame sentinel = {.n = 60};
	for (unsigned d = 0; d < 2; d++) {
		if (fwrite(&header, sizeof(header), 1, out->pcap[d]) != 1) exit(2);
		v3_fixture_packet(out->pcap[d], &sentinel, start - 5 * L_NS);
	}
}

static int v3_fixture_run(struct v3_fixture_out *out, struct env *e, const struct frame *frame,
                          int ifindex, __u64 stamp)
{
	v3_fixture_packet(out->pcap[ifindex == IN_IF], frame, stamp);
	return run(e, frame, ifindex, stamp);
}

static void v3_fixture_counts(FILE *out, const struct v3_capture_counts *c)
{
	fprintf(out, "{\"packets\":%llu,\"bytes\":%llu,\"malformed\":%llu,\"opener\":%llu,"
	        "\"verified\":%llu,\"unknown\":%llu,\"context_errors\":%llu,\"arp_acd\":%llu,"
	        "\"arp_unbound_reply\":%llu,\"udp_echo_outside_scope\":%llu,"
	        "\"unmatched\":%llu,\"outside_scope\":%llu,\"size\":[",
	        c->packets, c->bytes, c->malformed, c->opener, c->verified, c->unknown,
	        c->context_errors, c->arp_acd, c->arp_unbound_reply, c->udp_echo_outside_scope,
	        c->unmatched, c->outside_scope);
	for (unsigned i = 0; i < 8; i++) fprintf(out, "%s%llu", i ? "," : "", c->size[i]);
	fputs("]}", out);
}

static void v3_fixture_event(FILE *out, const struct v3_capture_event *event)
{
	fprintf(out, "{\"ev\":\"v3_capture\",\"abi\":%u,\"schema\":%u,\"cls\":%u,\"generation\":%llu,"
	        "\"epoch\":%llu,\"start_ns\":%llu,\"end_ns\":%llu,\"quality\":%u,\"capture_drops\":%llu,\"ingress\":",
	        event->abi, event->schema, event->cls, event->generation, event->epoch, event->start_ns,
	        event->end_ns, event->quality, event->capture_drops);
	v3_fixture_counts(out, &event->ingress);
	fputs(",\"reverse\":", out);
	v3_fixture_counts(out, &event->reverse);
	fputs("}\n", out);
}

static void v3_fixture_end(struct v3_fixture_out *out, __u64 end)
{
	if (!out->events) return;
	struct frame sentinel = {.n = 60};
	for (unsigned d = 0; d < 2; d++) {
		v3_fixture_packet(out->pcap[d], &sentinel, end);
		if (fclose(out->pcap[d])) exit(2);
		out->pcap[d] = NULL;
	}
	if (fclose(out->events)) exit(2);
	out->events = NULL;
}

#endif

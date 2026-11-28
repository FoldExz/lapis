/* Minimal XDP program used to test exported 9-feature C headers against the Linux eBPF verifier.
 * Compiled with -DMODEL_H='"<header>"', one of -DMODEL_TYPE_{DT,RF,MLP}=1, and -DMODEL_PREDICT_FN=<fn>.
 * Only loaded with bpftool for verifier inspection; never attached to a network interface. */

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <stdint.h>

#ifndef MODEL_H
#error "Define -DMODEL_H='\"header.h\"' when compiling"
#endif
#include MODEL_H

#ifndef N_FEATURES
#define N_FEATURES 9
#endif

#define MIN_PKT_BYTES (N_FEATURES * (int)sizeof(int32_t))

#if defined(MODEL_TYPE_DT) || defined(MODEL_TYPE_RF)

#ifndef MODEL_PREDICT_FN
#error "Define -DMODEL_PREDICT_FN=<predict_fn>"
#endif

SEC("xdp")
int xdp_ddos_detect(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	if (data + MIN_PKT_BYTES > data_end)
		return XDP_PASS;

	/* Volatile read keeps packet bytes opaque so clang and the verifier walk every branch. */
	volatile __u32 *raw = data;
	int32_t features[N_FEATURES];
	for (int i = 0; i < N_FEATURES; i++)
		features[i] = (int32_t)raw[i];

	int32_t label = MODEL_PREDICT_FN(features, N_FEATURES);
	return (label == 0) ? XDP_PASS : XDP_DROP;
}

#elif defined(MODEL_TYPE_MLP)

#ifndef MODEL_PREDICT_FN
#error "Define -DMODEL_PREDICT_FN=<predict_fn>"
#endif

SEC("xdp")
int xdp_ddos_detect(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	if (data + MIN_PKT_BYTES > data_end)
		return XDP_PASS;

	volatile __u32 *raw_pkt = data;
	int32_t raw[N_FEATURES];
	for (int i = 0; i < N_FEATURES; i++)
		raw[i] = (int32_t)raw_pkt[i];

#ifdef MODEL_NORMALIZE_FN
	int32_t norm[N_FEATURES];
	MODEL_NORMALIZE_FN(raw, norm);
	int32_t label = MODEL_PREDICT_FN(norm);
#else
	int32_t label = MODEL_PREDICT_FN(raw);
#endif

	return (label == 0) ? XDP_PASS : XDP_DROP;
}

#else
#error "Define one of -DMODEL_TYPE_DT=1, -DMODEL_TYPE_RF=1, or -DMODEL_TYPE_MLP=1"
#endif

char _license[] SEC("license") = "GPL";

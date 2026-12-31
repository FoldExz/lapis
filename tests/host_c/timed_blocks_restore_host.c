#include <assert.h>

#define main restore_timed_blocks_program
#include "../../src/tools/restore_timed_blocks.c"
#undef main

static struct {
	struct lapis_ops_block_key key[4];
	struct lapis_ops_block_val val[4];
	unsigned count, written;
	struct lapis_ops_block_key out_key[4];
	struct lapis_ops_block_val out_val[4];
	struct lapis_ops_block_ctrl from_ctrl[LAPIS_OPS_CTRL_SLOTS];
	struct lapis_ops_block_ctrl to_ctrl[LAPIS_OPS_CTRL_SLOTS];
	unsigned ctrl_written;
} fixture;

static unsigned find_key(const struct lapis_ops_block_key *key)
{
	for (unsigned i = 0; i < fixture.count; i++)
		if (!memcmp(key, &fixture.key[i], sizeof(*key))) return i;
	return fixture.count;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next)
{
	assert(fd == 1);
	unsigned i = key ? find_key(key) + 1 : 0;
	if (i >= fixture.count) return -ENOENT;
	memcpy(next, &fixture.key[i], sizeof(struct lapis_ops_block_key));
	return 0;
}

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	if (fd == 3 || fd == 4) {
		__u32 idx = *(const __u32 *)key;
		assert(idx < LAPIS_OPS_CTRL_SLOTS);
		memcpy(value, fd == 3 ? &fixture.from_ctrl[idx] : &fixture.to_ctrl[idx],
		       sizeof(struct lapis_ops_block_ctrl));
		return 0;
	}
	assert(fd == 1);
	unsigned i = find_key(key);
	assert(i < fixture.count);
	memcpy(value, &fixture.val[i], sizeof(struct lapis_ops_block_val));
	return 0;
}

int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	assert(flags == BPF_ANY);
	if (fd == 4) {
		__u32 idx = *(const __u32 *)key;
		assert(idx < LAPIS_OPS_CTRL_SLOTS);
		memcpy(&fixture.to_ctrl[idx], value, sizeof(struct lapis_ops_block_ctrl));
		fixture.ctrl_written++;
		return 0;
	}
	assert(fd == 2 && fixture.written < 4);
	unsigned i = fixture.written++;
	memcpy(&fixture.out_key[i], key, sizeof(struct lapis_ops_block_key));
	memcpy(&fixture.out_val[i], value, sizeof(struct lapis_ops_block_val));
	return 0;
}

int main(void)
{
	__u64 latest = 1;
	unsigned mask = 0, total = 0;

	/* Seed kind=0 (manual), kind=1 (ingress), kind=2 (v6) in ops_blocks (fd 1 -> fd 2). */
	fixture.count = 4;
	fixture.key[0].kind = LAPIS_OPS_KIND_MANUAL;
	fixture.key[0].addr[0] = 1;
	fixture.val[0].expires[0] = 100; /* expired at now=100 */

	fixture.key[1].kind = LAPIS_OPS_KIND_MANUAL;
	fixture.key[1].addr[0] = 2;
	fixture.val[1].expires[0] = 99;
	fixture.val[1].expires[1] = 140;
	fixture.val[1].expires[2] = 150;

	fixture.key[2].kind = LAPIS_OPS_KIND_INGRESS;
	fixture.key[2].proto = 6;
	fixture.key[2].dport = 443;
	fixture.key[2].addr[4] = 9;
	fixture.val[2].expires[0] = 180;

	fixture.key[3].kind = LAPIS_OPS_KIND_V6;
	fixture.key[3].prefix_len = 64;
	fixture.key[3].addr[0] = 0x20;
	fixture.val[3].expires[0] = 190;

	assert(!transfer_ops_blocks(1, 2, 100, &mask, &latest, &total));
	assert(total == 3 && fixture.written == 3 && latest == 190);
	assert(mask == (LAPIS_GATE_MANUAL | LAPIS_GATE_INGRESS | LAPIS_GATE_V6));
	assert(fixture.out_key[0].kind == LAPIS_OPS_KIND_MANUAL && fixture.out_key[0].addr[0] == 2);
	assert(fixture.out_val[0].expires[0] == 0 && fixture.out_val[0].expires[1] == 140 && fixture.out_val[0].expires[2] == 150);
	assert(fixture.out_key[1].kind == LAPIS_OPS_KIND_INGRESS && fixture.out_val[1].expires[0] == 180);
	assert(fixture.out_key[2].kind == LAPIS_OPS_KIND_V6 && fixture.out_val[2].expires[0] == 190);

	/* Seed double-buffered ops_block_ctrl with active_bank=1 (fd 3 -> fd 4). */
	fixture.from_ctrl[LAPIS_OPS_CTRL_GATE].gate = LAPIS_GATE_BANK_BIT | ((__u64)LAPIS_GATE_PREFIX << LAPIS_GATE_MASK_SHIFT) | 300ULL;
	fixture.from_ctrl[LAPIS_OPS_CTRL_BANK1].count = 2;
	fixture.from_ctrl[LAPIS_OPS_CTRL_BANK1].prefixes[0] = (struct lapis_ops_prefix_ent){ .src = 1, .exp_ns = 99 };
	fixture.from_ctrl[LAPIS_OPS_CTRL_BANK1].prefixes[1] = (struct lapis_ops_prefix_ent){ .src = 2, .exp_ns = 260 };

	/* M20: destination starts on bank 0, so transfer_ops_ctrl writes to inactive bank 1 and flips atomically. */
	assert(!transfer_ops_ctrl(3, 4, 100, &mask, &latest, &total));
	assert(total == 4 && latest == 260);
	assert(fixture.to_ctrl[LAPIS_OPS_CTRL_BANK1].count == 1);
	assert(fixture.to_ctrl[LAPIS_OPS_CTRL_BANK1].prefixes[0].src == 2);
	assert(fixture.to_ctrl[LAPIS_OPS_CTRL_BANK1].gate == 260);
	assert(fixture.to_ctrl[LAPIS_OPS_CTRL_BANK0].count == 0);
	__u64 gw = fixture.to_ctrl[LAPIS_OPS_CTRL_GATE].gate;
	assert(((gw >> LAPIS_GATE_BANK_SHIFT) & 1U) == 1);
	assert(((gw >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS) ==
	       (LAPIS_GATE_MANUAL | LAPIS_GATE_INGRESS | LAPIS_GATE_PREFIX | LAPIS_GATE_V6));
	assert((gw & LAPIS_GATE_EXP_MASK) == 260);
	puts("Timed block restore retains live deadlines across ops_blocks and double-buffered ops_block_ctrl.");
}

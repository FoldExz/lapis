#include <assert.h>

#define main restore_timed_blocks_program
#include "../user/restore_timed_blocks.c"
#undef main

static struct {
	union block_key key[3];
	__u64 expiry[3][C_N - C_ICMP];
	size_t key_size, value_size;
	unsigned count, written;
	union block_key output_key[3];
	__u64 output_value[3][C_N - C_ICMP];
} fixture;

static unsigned find_key(const void *key)
{
	for (unsigned i = 0; i < fixture.count; i++)
		if (!memcmp(key, &fixture.key[i], fixture.key_size)) return i;
	return fixture.count;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next)
{
	assert(fd == 1);
	unsigned i = key ? find_key(key) + 1 : 0;
	if (i >= fixture.count) return -ENOENT;
	memcpy(next, &fixture.key[i], fixture.key_size);
	return 0;
}

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	assert(fd == 1);
	unsigned i = find_key(key);
	assert(i < fixture.count);
	memcpy(value, fixture.expiry[i], fixture.value_size);
	return 0;
}

int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	assert(fd == 2 && flags == BPF_ANY && fixture.written < 3);
	unsigned i = fixture.written++;
	memcpy(&fixture.output_key[i], key, fixture.key_size);
	memcpy(fixture.output_value[i], value, fixture.value_size);
	return 0;
}

int main(void)
{
	__u64 latest = 1;
	unsigned total = 0;
	fixture.key_size = sizeof(__u32);
	fixture.value_size = sizeof(struct manual_block);
	fixture.count = 2;
	fixture.key[0].ipv4 = 1;
	fixture.key[1].ipv4 = 2;
	fixture.expiry[0][0] = 100;
	fixture.expiry[1][0] = 99;
	fixture.expiry[1][1] = 140;
	fixture.expiry[1][2] = 150;
	assert(!transfer_map(1, 2, &block_maps[0], 100, &latest, &total));
	assert(total == 1 && fixture.written == 1 && latest == 150);
	assert(fixture.output_key[0].ipv4 == 2 && fixture.output_value[0][0] == 0);
	assert(fixture.output_value[0][1] == 140 && fixture.output_value[0][2] == 150);

	memset(&fixture, 0, sizeof(fixture));
	fixture.key_size = sizeof(struct prefix_block_key);
	fixture.value_size = sizeof(__u64);
	fixture.count = 3;
	fixture.key[0].prefix.tuple.proto = PREFIX_BLOCK_GATE_PROTO;
	fixture.expiry[0][0] = 300;
	fixture.key[1].prefix.tuple.src = 1;
	fixture.expiry[1][0] = 99;
	fixture.key[2].prefix.tuple.src = 2;
	fixture.expiry[2][0] = 160;
	assert(!transfer_map(1, 2, &block_maps[2], 100, &latest, &total));
	assert(total == 2 && fixture.written == 2 && latest == 160);
	assert(fixture.output_key[0].prefix.tuple.src == 2 && fixture.output_value[0][0] == 160);
	assert(fixture.output_key[1].prefix.tuple.proto == PREFIX_BLOCK_GATE_PROTO && fixture.output_value[1][0] == 160);
	puts("Timed block restore retains live deadlines and rebuilds the map gate.");
}

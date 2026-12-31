#ifndef LAPIS_SYNTAX_BPF_H
#define LAPIS_SYNTAX_BPF_H
#include <linux/bpf.h>
int bpf_map_update_elem(int,const void *,const void *,__u64);
int bpf_map_lookup_elem(int,const void *,void *);
int bpf_map_delete_elem(int,const void *);
int bpf_map_get_next_key(int,const void *,void *);
#endif

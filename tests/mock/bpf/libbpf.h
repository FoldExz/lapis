/* Syntax-only stand-in. Real host builds use installed libbpf headers. */
#ifndef LAPIS_SYNTAX_LIBBPF_H
#define LAPIS_SYNTAX_LIBBPF_H
#include <stddef.h>
#include <stdarg.h>
#include <linux/types.h>
struct bpf_object; struct bpf_program; struct bpf_map; struct ring_buffer;
enum libbpf_print_level { LIBBPF_WARN, LIBBPF_INFO, LIBBPF_DEBUG };
#define LIBBPF_STRICT_ALL 0xffff
#define LIBBPF_OPTS(type,name,...) struct type name={.sz=sizeof(struct type),__VA_ARGS__}
struct bpf_test_run_opts { size_t sz; const void *data_in; __u32 data_size_in; void *data_out; __u32 data_size_out,repeat,retval; };
struct bpf_xdp_attach_opts { size_t sz; int old_prog_fd; };
struct bpf_object *bpf_object__open_file(const char *,const void *);
long libbpf_get_error(const void *);
int bpf_object__load(struct bpf_object *);
void bpf_object__close(struct bpf_object *);
struct bpf_program *bpf_object__find_program_by_name(struct bpf_object *,const char *);
struct bpf_map *bpf_object__find_map_by_name(struct bpf_object *,const char *);
int bpf_program__fd(const struct bpf_program *);
int bpf_map__fd(const struct bpf_map *);
int libbpf_num_possible_cpus(void);
void libbpf_set_print(int (*)(enum libbpf_print_level,const char *,va_list));
int libbpf_set_strict_mode(int);
int bpf_prog_test_run_opts(int,struct bpf_test_run_opts *);
int bpf_xdp_attach(int,int,__u32,const struct bpf_xdp_attach_opts *);
int bpf_xdp_detach(int,__u32,const struct bpf_xdp_attach_opts *);
int bpf_program__set_log_level(struct bpf_program *,__u32);
struct bpf_program *bpf_object__next_program(const struct bpf_object *,struct bpf_program *);
#define bpf_object__for_each_program(p,o) for(p=bpf_object__next_program(o,NULL);p;p=bpf_object__next_program(o,p))
struct ring_buffer *ring_buffer__new(int,int (*)(void *,void *,size_t),void *,const void *);
void ring_buffer__free(struct ring_buffer *);
int ring_buffer__poll(struct ring_buffer *,int);
#endif

#include <stdio.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
static int pr(enum libbpf_print_level l, const char *f, va_list a){ if(l==LIBBPF_DEBUG) return 0; return vfprintf(stderr,f,a);} 
int main(int argc,char**argv){
  struct rlimit lim={RLIM_INFINITY,RLIM_INFINITY}; setrlimit(RLIMIT_MEMLOCK,&lim);
  libbpf_set_print(pr);
  struct bpf_object *o=bpf_object__open_file(argv[1],NULL); if(libbpf_get_error(o)){fprintf(stderr,"open fail\n");return 1;}
  if(argc>2){ /* verbose verifier log level 1 */ struct bpf_program *p; bpf_object__for_each_program(p,o) bpf_program__set_log_level(p,1);}
  int rc=bpf_object__load(o);
  struct bpf_program *p; bpf_object__for_each_program(p,o){ printf("prog %s insns=%zu\n",bpf_program__name(p),bpf_program__insn_cnt(p)); }
  printf("load rc=%d\n",rc); bpf_object__close(o); return rc?1:0; }

#include <arpa/inet.h>
#define bpf_ntohl(x) ntohl(x)
#define bpf_htonl(x) htonl(x)
#define bpf_ntohs(x) ntohs(x)
#define bpf_htons(x) htons(x)

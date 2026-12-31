#include "harness/mock_env.h"
#include "suites/datapath_tests.h"
#include "suites/control_and_ml_tests.h"
#ifndef SECURITY_HOST_NO_MAIN
int main(void)
{
 initmaps();wire=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);assert(wire!=MAP_FAILED);
 window_tests();event_loss_tests();management_admission_tests();overload_cpu_tests();challenge_tests();challenge_prefix_tests();verdict_tests();watchdog_tests();passive_tests();host_tcp_tests();sockops_tests();host_egress_tests();ipv6_guard_tests();class_isolation_tests();challenge_promotion_tests();flow_tests();udp_service_roles();fragment_tests();port_block_tests();transaction_tests();tcp_fragment_attack();timer_tests();replay_race();capacity_tests();
 vlan_depth_tests();heavy_hitter_window_tests();tcp_grant_scope_tests();
 manual_fragment_tests();ipv4_pmtu_tests();
 bundle_tests();bundle_integrity_tests();detect_config_tests();
 ipv6_window_sync_tests();ipv6_big_tcp_egress_test();
 p1_protocol_regressions();p1_ipv6_regressions();
 post_auth_cgnat_tests();
 twotier_r1_r2_host_tests();
 printf("security_host: %d checks passed (helper emulation; NOT BPF verifier validation)\n",checks);
 munmap(wire,4096);for(unsigned i=0;i<nm;i++){free(mm[i].keys);free(mm[i].vals);free(mm[i].used);}return 0;
}
#endif

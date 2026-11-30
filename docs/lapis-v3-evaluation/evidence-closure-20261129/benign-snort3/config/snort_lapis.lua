HOME_NET = '192.168.20.0/24'
EXTERNAL_NET = 'any'
network = { checksum_eval = 'none', checksum_drop = 'none' }
stream = { }
stream_ip = { }
stream_icmp = { }
stream_tcp = { policy = 'linux' }
stream_udp = { }
daq = {
    modules = { { name = 'nfq', mode = 'inline', variables = { 'queue_maxlen=4096', 'fail_open' } } },
    inputs = { '0' }
}
ips = {
    mode = 'inline',
    enable_builtin_rules = false,
    include = '/home/fxz/lapis/docs/lapis-v3-evaluation/evidence-closure-20261129/benign-snort3/config/lapis_bench.rules'
}
alert_fast = { file = true }

//go:build ignore
#include<linux/bpf.h>
#include<bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} netbytescnt SEC(".maps");

SEC("xdp")
int count_net_bytes(struct xdp_md *ctx) {
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&netbytescnt, &key);
    if(count) {
        __sync_fetch_and_add(count, ctx->data_end - ctx->data);
    }

    return XDP_PASS;
}

char __license[] SEC("license") = "Dual MIT/GPL";
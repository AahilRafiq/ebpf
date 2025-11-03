//go:build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/if_vlan.h>
#include <arpa/inet.h>

/*
 * Copied from - https://docs.huihoo.com/doxygen/linux/kernel/3.7/linux_2if__vlan_8h_source.html
 *  struct vlan_hdr - vlan header
 *  @h_vlan_TCI: priority and VLAN ID
 *  @h_vlan_encapsulated_proto: packet type ID or len
 */
struct vlan_hdr {
    __be16  h_vlan_TCI;
    __be16  h_vlan_encapsulated_proto;
};

SEC("xdp")
int blockip(struct xdp_md *ctx) {
    void *data = (void *)(long)(ctx->data);
    void *data_end = (void *)(long)(ctx->data_end);

    struct ethhdr *eth = data;
    __u64 offset = sizeof(*eth);

    if((void*)data + sizeof(*eth) > data_end) {
        return XDP_ABORTED;
    }
    __u16 ethtype = eth->h_proto;

    // handle VLAN tagged packet
    if(ntohs(ethtype) == ETH_P_8021Q || ntohs(ethtype) == ETH_P_8021AD) {
        struct vlan_hdr *vlan_hdr = data + offset;
        offset += sizeof(*vlan_hdr);
        if ((void *)vlan_hdr + sizeof(*vlan_hdr) > data_end) {
            return XDP_ABORTED;
        }
        ethtype = vlan_hdr->h_vlan_encapsulated_proto;
    }

    // Only handling IPV4
    if(ntohs(ethtype) != ETH_P_IP) {
        return XDP_PASS;
    }

    struct iphdr *iph = data + offset;
    if ((void *)iph + sizeof(*iph) > data_end) {
        return XDP_ABORTED;
    }

    __u32 ip_src = iph->saddr;
    if(ntohl(ip_src) == 571803954) {
        bpf_printk("DROPPING packet %pI4", &iph->saddr);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

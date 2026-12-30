#ifndef WAVETAIL_LB_PROXY_PKT_H
#define WAVETAIL_LB_PROXY_PKT_H

#include "arp_snoop_pkt.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* Protocol references: RFC 826 (ARP), RFC 4861 §4.3/§4.4/§7.2.8 (ND/Proxy
 * NA), RFC 2131/2132 (DHCPv4), RFC 3046 (option 82), RFC 8415 §21.18
 * (Interface-ID), RFC 6762/6763 (mDNS/DNS-SD).
 * Sizing rule (see arp_snoop_pkt.h): 256 clients/radio minimum, per-AP
 * capacity 2048 STAs, and >= 8 IPv4 + >= 32 IPv6 addresses per client.
 * One shared (family, addr)-keyed table: SNOOP_MAX_MACS x (8 + 32). */
#define LB_MAX_BINDINGS (SNOOP_MAX_MACS * (SNOOP_MAX_V4_PER_MAC + SNOOP_MAX_V6_PER_MAC))
#define LB_MAX_LOCAL_MACS SNOOP_MAX_MACS
#define LB_MAX_LOCAL_ADDRS 64
#define LB_BINDING_TTL_S 3600

struct lb_binding {
	int family; /* AF_INET or AF_INET6 */
	uint8_t addr[16];
	uint8_t mac[6];
	time_t seen;
};

struct lb_table {
	struct lb_binding entries[LB_MAX_BINDINGS];
	int count;

	/* MACs currently learned on local-breakout wireless bridge ports. */
	uint8_t local_macs[LB_MAX_LOCAL_MACS][6];
	int local_mac_count;

	/* MACs learned on the wired/uplink side of br-lan. */
	uint8_t uplink_macs[LB_MAX_LOCAL_MACS][6];
	int uplink_mac_count;

	/* Addresses configured on br-lan (the AP itself). */
	uint8_t local_v4[LB_MAX_LOCAL_ADDRS][4];
	int local_v4_count;
	uint8_t local_v6[LB_MAX_LOCAL_ADDRS][16];
	int local_v6_count;
};

#define LB_MDNS_MAX_DEVICES 64
#define LB_MDNS_MAX_SERVICES 32

struct lb_mdns_device {
	uint8_t mac[6];
	char services[LB_MDNS_MAX_SERVICES][32];
	int nservices;
};

struct lb_mdns_policy {
	bool active;
	struct lb_mdns_device devices[LB_MDNS_MAX_DEVICES];
	int ndevices;
};

void lb_mdns_policy_reset(struct lb_mdns_policy *p);
bool lb_mdns_policy_parse_line(struct lb_mdns_policy *p, const char *line);
bool lb_mdns_policy_allows(const struct lb_mdns_policy *p, const uint8_t mac[6],
			   char services[][32], int nservices, bool is_response);

void lb_table_init(struct lb_table *t);
void lb_prune_bindings(struct lb_table *t, time_t now);
void lb_learn_v4(struct lb_table *t, const uint8_t ip4[4], const uint8_t mac[6], time_t now);
void lb_learn_v4_dhcp(struct lb_table *t, const uint8_t ip4[4], const uint8_t mac[6], time_t now);
void lb_learn_v6(struct lb_table *t, const uint8_t ip6[16], const uint8_t mac[6], time_t now);
const struct lb_binding *lb_lookup_v4(const struct lb_table *t, const uint8_t ip4[4], time_t now);
const struct lb_binding *lb_lookup_v6(const struct lb_table *t, const uint8_t ip6[16], time_t now);

void lb_clear_local_macs(struct lb_table *t);
void lb_add_local_mac(struct lb_table *t, const uint8_t mac[6]);
bool lb_mac_is_local_wifi(const struct lb_table *t, const uint8_t mac[6]);
void lb_clear_uplink_macs(struct lb_table *t);
void lb_add_uplink_mac(struct lb_table *t, const uint8_t mac[6]);
bool lb_mac_is_uplink(const struct lb_table *t, const uint8_t mac[6]);

void lb_clear_local_addrs(struct lb_table *t);
void lb_add_local_v4(struct lb_table *t, const uint8_t ip4[4]);
void lb_add_local_v6(struct lb_table *t, const uint8_t ip6[16]);
bool lb_ip_is_local(const struct lb_table *t, int family, const uint8_t *addr);

bool lb_mac_valid_unicast(const uint8_t mac[6]);
bool lb_ipv4_valid_unicast(const uint8_t ip4[4]);
bool lb_ipv6_valid_unicast(const uint8_t ip6[16]);

bool lb_parse_arp(const uint8_t *buf, size_t len, uint16_t *op,
		  uint8_t sha[6], uint8_t spa[4], uint8_t tha[6], uint8_t tpa[4]);
size_t lb_build_arp_reply(uint8_t *out, size_t outlen,
			  const uint8_t dst_mac[6], const uint8_t src_mac[6],
			  const uint8_t sender_ip[4], const uint8_t target_mac[6],
			  const uint8_t target_ip[4]);

bool lb_parse_dhcp_reply(const uint8_t *buf, size_t len, uint8_t *msgtype,
			 uint8_t yiaddr[4], uint8_t chaddr[6]);
bool lb_parse_dhcp_request(const uint8_t *buf, size_t len, uint8_t *msgtype,
			   uint8_t chaddr[6]);
int lb_insert_dhcpv4_option82(const uint8_t *in, size_t inlen,
			      const char *circuit_id, const char *remote_id,
			      uint8_t *out, size_t outcap, size_t *outlen);
bool lb_strip_dhcpv4_option82(const uint8_t *in, size_t inlen,
			      uint8_t *out, size_t outcap, size_t *outlen);
bool lb_parse_dhcpv6(const uint8_t *buf, size_t len, uint8_t *msgtype,
		     uint8_t *client_id, size_t *client_id_len,
		     uint8_t src_mac[6], uint8_t src_ip6[16]);
int lb_insert_dhcpv6_interface_id(const uint8_t *in, size_t inlen,
				  const char *interface_id,
				  uint8_t *out, size_t outcap, size_t *outlen);
bool lb_rewrite_dhcpv6_reply(const uint8_t *in, size_t inlen,
			     const uint8_t client_mac[6],
			     const uint8_t client_ll[16],
			     uint8_t *out, size_t outcap, size_t *outlen);
bool lb_mdns_services(const uint8_t *buf, size_t len, bool *is_response,
		      char services[][32], int max_services, int *nservices);
bool lb_parse_dhcp_ack(const uint8_t *buf, size_t len, uint8_t yiaddr[4], uint8_t chaddr[6]);

bool lb_parse_nd(const uint8_t *buf, size_t len, uint8_t *type,
		 uint8_t eth_src[6], uint8_t src_ip6[16], uint8_t dst_ip6[16],
		 uint8_t target_ip6[16], uint8_t lladdr[6], bool *has_lladdr);
uint16_t lb_icmp6_checksum(const uint8_t src6[16], const uint8_t dst6[16],
			   const uint8_t *icmp, size_t len);
size_t lb_build_na(uint8_t *out, size_t outlen,
		   const uint8_t dst_mac[6], const uint8_t src_mac[6],
		   const uint8_t src_ip6[16], const uint8_t dst_ip6[16],
		   const uint8_t target_ip6[16], uint8_t flags);

/* Return the number of local wireless clients that should receive an exact
 * L2 unicast copy of a multicast RA/NA frame; dsts receives their MACs. */
int lb_nd_multicast_relay_targets(const struct lb_table *t, const uint8_t *buf,
				  size_t len, uint8_t dsts[][6], int max_dsts,
				  bool *is_ra);

/* Return 1 and fill out/out_len when a proxy reply should be sent. */
int lb_handle_arp_frame(struct lb_table *t, const uint8_t *buf, size_t len,
			uint8_t *out, size_t outlen, size_t *out_len, time_t now);
int lb_handle_nd_frame(struct lb_table *t, const uint8_t *buf, size_t len,
		       uint8_t *out, size_t outlen, size_t *out_len, time_t now);
/* Return 1 when a DHCPv4 ACK binding was learned. */
int lb_handle_dhcp_frame(struct lb_table *t, const uint8_t *buf, size_t len, time_t now);

#endif

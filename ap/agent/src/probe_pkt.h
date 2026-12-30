#ifndef WAVETAIL_PROBE_PKT_H
#define WAVETAIL_PROBE_PKT_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <linux/filter.h>

/* Build an Ethernet/IPv4/UDP DHCPDISCOVER (RFC 2131 §4.1, RFC 2132 §2/§9).
 * Returns frame length or -1. */
int probe_build_dhcp_discover(uint8_t *buf, size_t cap,
			      const uint8_t mac[6], uint32_t xid);

/* Parse a DHCPOFFER/ACK/NAK matching xid+mac. Returns 1 on match, 0 otherwise.
 * offered_ip/server_ip/dns are network-order bytes; dns_count is capped at 4. */
int probe_parse_dhcp_reply(const uint8_t *frame, size_t len,
			   uint32_t xid, const uint8_t mac[6],
			   uint8_t msg_type, uint8_t offered_ip[4],
			   uint8_t server_ip[4], uint8_t dns[4][4],
			   int *dns_count);

/* Build a DNS A query for name (RFC 1035 §4.1.1/§4.1.2). Returns length or -1. */
int probe_build_dns_a(uint8_t *buf, size_t cap, uint16_t id, const char *name);

/* Parse a DNS response for id; returns 1 and writes first A answer to out[4]. */
int probe_parse_dns_a(const uint8_t *buf, size_t len, uint16_t id, uint8_t out[4]);

/* 16-bit ones-complement checksum helper (RFC 1071 §1; IP/ICMP). */
uint16_t probe_csum16(const void *data, size_t len, uint32_t init);

/* Elapsed milliseconds between two CLOCK_MONOTONIC timestamps (saturating). */
long probe_elapsed_ms(const struct timespec *start, const struct timespec *now);

/* Build the kernel filter for DHCPv4 server replies (IPv4 UDP dport 68). */
int probe_build_dhcp_reply_bpf(struct sock_filter *out, size_t cap);

/* Per-AP identity tag derived from the interface MAC. */
uint16_t probe_ap_tag(const uint8_t hw[6]);

/* Locally administered probe client MAC unique per AP and VLAN. */
void probe_build_client_mac(uint8_t mac[6], uint16_t ap_tag, uint16_t vlan);

#endif

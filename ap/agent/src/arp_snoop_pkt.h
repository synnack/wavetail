#ifndef WAVETAIL_ARP_SNOOP_PKT_H
#define WAVETAIL_ARP_SNOOP_PKT_H

/* MAC->address binding tables for the controller binding report (tunnel
 * mode). Sizing rule: 256 associated clients per radio minimum, with a
 * per-AP capacity of 2048 STAs (well above the 768 triple-radio floor and
 * the 512 dual-radio test target) plus wired headroom. Every client may
 * hold several addresses (>= 8 ARP/IPv4, >= 32 ND/IPv6). The tables
 * therefore hold one entry per (MAC, address) pair: 4096 MACs
 * (2 x 2048 STAs) x 8 v4 and x 32 v6. Keyed by pair, a full table evicts
 * the least-recently-seen entry, and a MAC at its per-MAC cap evicts its
 * own oldest address. */

#include <stddef.h>
#include <time.h>

#define AP_MAX_STAS 2048
#define SNOOP_MAX_MACS 4096
#define SNOOP_MAX_V4_PER_MAC 8
#define SNOOP_MAX_V6_PER_MAC 32
#define SNOOP_MAX_V4 (SNOOP_MAX_MACS * SNOOP_MAX_V4_PER_MAC)
#define SNOOP_MAX_V6 (SNOOP_MAX_MACS * SNOOP_MAX_V6_PER_MAC)

struct snoop_pair {
	char mac[18];
	char addr[46]; /* dotted quad or full-form IPv6 */
	time_t seen;
	time_t posted; /* last successful report to a controller; 0 = never */
};

/* Parse one Ethernet ARP frame into its sender (mac, ip) binding.
 * Returns 1 for a valid ARP request/reply sender binding, 0 otherwise.
 * Free of globals so it can be unit-tested standalone. */
/* RFC 826 ARP sender-binding parser. */
int arp_parse_frame(const unsigned char *buf, int n, char *mac, int macsz,
		    char *ip, int ipsz);

/* Parse one Ethernet + IPv6 + ICMPv6 Neighbor Solicitation / Advertisement
 * frame into the sender (mac, ipv6) binding (RFC 4861 §4.3/§4.4).
 * Frames with the unspecified
 * source address (::, DAD probes) carry no usable binding and yield 0. */
int nd_parse_frame(const unsigned char *buf, int n, char *mac, int macsz,
		   char *ip6, int ipsz);

/* Case-insensitive membership test for a MAC address string. Used to skip
 * the AP's own bridge/local interface MACs so their ARP/ND frames are not
 * reported to the controller as client bindings. */
int snoop_mac_in_list(const char *mac, const char *const *macs, int n);

/* Insert or refresh a binding in a pair table keyed by (mac, addr):
 * - an existing pair only refreshes `seen` (DHCP renew / ND refresh),
 * - a new pair for a MAC at its cap evicts that MAC's oldest entry,
 * - a new pair into a full table evicts the globally oldest entry. */
void snoop_record(struct snoop_pair *t, int *n, int max_total, int per_mac,
		  const char *mac, const char *addr, time_t now);

/* Re-post cadence: the controller expires a binding after 1h, so each pair
 * is re-announced well before that (TTL/6). New or changed pairs (posted
 * == 0) are due immediately. Reporting every cycle instead would cost one
 * TLS handshake per pair per 30s — thousands per cycle at fleet scale. */
#define SNOOP_POST_INTERVAL_S 600
static inline int snoop_needs_post(time_t seen, time_t posted, time_t now)
{
	(void)seen;
	if (posted == 0) return 1;
	return now - posted >= SNOOP_POST_INTERVAL_S;
}

#endif

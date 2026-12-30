// SPDX-License-Identifier: GPL-2.0
/*
 * l2tun - lean L2 tunnel fast path for GRE (TEB) and VXLAN.
 *
 * A small net_device that prepends a preconfigured outer Ethernet/IP/GRE or
 * Ethernet/IP/UDP/VXLAN header to an inner Ethernet frame and transmits it on
 * a lower net_device, bypassing the bridge/gretap/vxlan/IP output stack.
 * Flows are selected only by the inner L2 source MAC, so one client always
 * maps to the same peer (stable across flows, no MAC moves between
 * controllers).  Up to two peers are supported; both active means hash by
 * source MAC, one active means failover to that peer.
 *
 * Configuration is exposed as per-netdev sysfs attributes for the lab
 * prototype (lower, decap, peer0, peer1).  The netdev/rtnetlink part is kept
 * deliberately small so the ABI can be moved to rtnetlink attributes before
 * upstreaming.
 *
 * Protocol references: RFC 2784 §2.1/§2.4 (GRE header/protocol type; TEB
 * EtherType 0x6558), RFC 7348 §5 (VXLAN header, VNI, UDP port 4789),
 * RFC 4303 §2/§3 (ESP transport-mode protection), RFC 4106 (AES-GCM ESP),
 * RFC 8200 §3 (IPv6 outer header), RFC 791 §3.1 (IPv4 outer header/checksum),
 * RFC 768 (UDP checksum), and 802.11-2020 §9.3.2.1 (raw 802.11 MPDU payload
 * carried in the custom 0x88B5 split-MAC frame).
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/version.h>
#include <linux/etherdevice.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/inet.h>
#include <linux/hex.h>
#include <linux/skbuff.h>
#include <linux/rtnetlink.h>
#include <linux/device.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/jiffies.h>
#include <net/rtnetlink.h>
#include <net/net_namespace.h>
#include <net/ipv6.h>
#include <net/checksum.h>
#include <net/gso.h>
#include <net/gre.h>
#include <net/route.h>
#include <net/ip6_route.h>
#include <net/xfrm.h>
#include <linux/in.h>
#include <linux/rculist.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>

#define L2TUN_MODE_GRE   1
#define L2TUN_MODE_VXLAN 2
#define L2TUN_GRE_PROTO  htons(ETH_P_TEB)
#define L2TUN_GRE_KEY    htons(0x2000)
#define L2TUN_RAW_ETH_P  htons(0x88B5)
#define L2TUN_RAW_HDR_LEN 10
#define L2TUN_RAW_MAX_FRAME 16384
#define L2TUN_RAW_SLOTS 32
#define L2TUN_RAW_TIMEOUT (2 * HZ)

enum l2tun_protection { L2TUN_PLAIN, L2TUN_IPSEC, L2TUN_WG };
static const char *const protection_names[] = { "none", "ipsec", "wireguard" };

struct l2tun_peer {
	u8 active;
	u8 mode;
	u8 ip_ver;
	u8 slot;
	u8 src_mac[ETH_ALEN];
	u8 dst_mac[ETH_ALEN];
	u8 src_ip[16];
	u8 dst_ip[16];
	u32 key;
	u32 vni;
};

struct l2tun_raw_reasm {
	u16 id;
	u16 total;
	u16 flow;
	u8 *data;
	u8 *got;
	unsigned int received;
	unsigned long last;
	bool used;
};

struct l2tun_priv {
	spinlock_t lock;
	struct net_device *dev;
	struct net_device *lower;
	struct net_device *decap;
	struct net_device *inject;
	enum l2tun_protection protection;
	struct l2tun_peer peer[2];
	struct l2tun_raw_reasm reasm[L2TUN_RAW_SLOTS];
	struct list_head list;
};

static struct list_head l2tun_devs;
static struct mutex l2tun_devs_lock;

static struct net_device *l2tun_dev_from_attr(struct device *d)
{
	return container_of(d, struct net_device, dev);
}

/* Caller holds RTNL. */
static void l2tun_clear_decap_locked(struct net_device *dev)
{
	struct l2tun_priv *priv = netdev_priv(dev);

	if (!priv->decap)
		return;
	netdev_rx_handler_unregister(priv->decap);
	dev_put(priv->decap);
	priv->decap = NULL;
}

static rx_handler_result_t l2tun_rx_handler(struct sk_buff **pskb)
{
	struct sk_buff *skb = *pskb;
	struct net_device *l2tun = rcu_dereference(skb->dev->rx_handler_data);

	if (!l2tun || !netif_running(l2tun))
		return RX_HANDLER_PASS;
	if (READ_ONCE(((struct l2tun_priv *)netdev_priv(l2tun))->protection))
		return RX_HANDLER_PASS;

	skb->dev = l2tun;
	dev_sw_netstats_rx_add(l2tun, skb->len);
	netif_receive_skb(skb);
	return RX_HANDLER_CONSUMED;
}

static ssize_t lower_show(struct device *d, struct device_attribute *attr, char *buf)
{
	(void)attr;
	struct l2tun_priv *priv = netdev_priv(l2tun_dev_from_attr(d));
	ssize_t ret;
	spin_lock_bh(&priv->lock);
	ret = sysfs_emit(buf, "%s\n", priv->lower ? priv->lower->name : "");
	spin_unlock_bh(&priv->lock);
	return ret;
}

static ssize_t lower_store(struct device *d, struct device_attribute *attr,
			   const char *buf, size_t len)
{
	(void)attr;
	struct net_device *dev = l2tun_dev_from_attr(d);
	struct l2tun_priv *priv = netdev_priv(dev);
	char name[IFNAMSIZ];
	struct net_device *new;
	unsigned long flags;

	if (sscanf(buf, "%15s", name) != 1)
		return -EINVAL;
	new = dev_get_by_name(&init_net, name);
	if (!new)
		return -ENODEV;
	if (new == dev) {
		dev_put(new);
		return -EINVAL;
	}
	spin_lock_irqsave(&priv->lock, flags);
	swap(priv->lower, new);
	spin_unlock_irqrestore(&priv->lock, flags);
	if (new)
		dev_put(new);
	return len;
}
static DEVICE_ATTR_RW(lower);

/* Set before bringing the port up. BFD peer updates must never change this. */
static ssize_t protection_show(struct device *d, struct device_attribute *attr, char *buf)
{
	(void)attr;
	struct l2tun_priv *priv = netdev_priv(l2tun_dev_from_attr(d));

	return sysfs_emit(buf, "%s\n", protection_names[READ_ONCE(priv->protection)]);
}

static ssize_t protection_store(struct device *d, struct device_attribute *attr,
				const char *buf, size_t len)
{
	(void)attr;
	struct net_device *dev = l2tun_dev_from_attr(d);
	struct l2tun_priv *priv = netdev_priv(dev);
	int mode = sysfs_match_string(protection_names, buf);

	if (mode < 0)
		return mode;
	if (!rtnl_trylock())
		return -EBUSY;
	if ((netif_running(dev) && priv->protection != mode) || (mode && priv->decap)) {
		rtnl_unlock();
		return -EBUSY;
	}
	WRITE_ONCE(priv->protection, mode);
	rtnl_unlock();
	return len;
}
static DEVICE_ATTR_RW(protection);

static ssize_t inject_show(struct device *d, struct device_attribute *attr, char *buf)
{
	(void)attr;
	struct l2tun_priv *priv = netdev_priv(l2tun_dev_from_attr(d));
	ssize_t ret;
	spin_lock_bh(&priv->lock);
	ret = sysfs_emit(buf, "%s\n", priv->inject ? priv->inject->name : "");
	spin_unlock_bh(&priv->lock);
	return ret;
}

static ssize_t inject_store(struct device *d, struct device_attribute *attr,
			    const char *buf, size_t len)
{
	(void)attr;
	struct net_device *dev = l2tun_dev_from_attr(d);
	struct l2tun_priv *priv = netdev_priv(dev);
	char name[IFNAMSIZ];
	struct net_device *new = NULL;
	unsigned long flags;

	if (sscanf(buf, "%15s", name) != 1)
		return -EINVAL;
	if (strcmp(name, "none") != 0) {
		new = dev_get_by_name(&init_net, name);
		if (!new)
			return -ENODEV;
		if (new == dev) {
			dev_put(new);
			return -EINVAL;
		}
	}
	spin_lock_irqsave(&priv->lock, flags);
	{
		struct net_device *old = priv->inject;
		priv->inject = new;
		spin_unlock_irqrestore(&priv->lock, flags);
		if (old)
			dev_put(old);
	}
	return len;
}
static DEVICE_ATTR_RW(inject);

static ssize_t decap_show(struct device *d, struct device_attribute *attr, char *buf)
{
	(void)attr;
	struct l2tun_priv *priv = netdev_priv(l2tun_dev_from_attr(d));
	ssize_t ret;
	if (!rtnl_trylock())
		return -EBUSY;
	ret = sysfs_emit(buf, "%s\n", priv->decap ? priv->decap->name : "");
	rtnl_unlock();
	return ret;
}

static ssize_t decap_store(struct device *d, struct device_attribute *attr,
			   const char *buf, size_t len)
{
	(void)attr;
	struct net_device *dev = l2tun_dev_from_attr(d);
	struct l2tun_priv *priv = netdev_priv(dev);
	char name[IFNAMSIZ];
	struct net_device *new = NULL;
	int ret;

	if (sscanf(buf, "%15s", name) != 1)
		return -EINVAL;
	if (strcmp(name, "none") != 0) {
		new = dev_get_by_name(&init_net, name);
		if (!new)
			return -ENODEV;
		if (new == dev) {
			dev_put(new);
			return -EINVAL;
		}
	}
	if (!rtnl_trylock()) {
		if (new)
			dev_put(new);
		return -EBUSY;
	}
	if (new) {
		if (priv->protection || priv->decap == new) {
			ret = priv->protection ? -EPERM : len;
			rtnl_unlock();
			dev_put(new);
			return ret;
		}
		ret = netdev_rx_handler_register(new, l2tun_rx_handler, dev);
		if (ret) {
			rtnl_unlock();
			dev_put(new);
			return ret;
		}
	}
	l2tun_clear_decap_locked(dev);
	priv->decap = new;
	rtnl_unlock();
	return len;
}
static DEVICE_ATTR_RW(decap);

static int l2tun_parse_peer(struct l2tun_peer *p, char *buf)
{
	char *tok;
	u8 mac[ETH_ALEN];
	int rc = 0;

	memset(p, 0, sizeof(*p));
	p->active = 1;
	while ((tok = strsep(&buf, " \t\r\n")) != NULL) {
		char *eq;
		if (!*tok)
			continue;
		eq = strchr(tok, '=');
		if (!eq)
			continue;
		*eq++ = 0;
		if (!strcmp(tok, "active")) {
			u32 v;
			if (kstrtou32(eq, 0, &v))
				rc = -EINVAL;
			else
				p->active = !!v;
		} else if (!strcmp(tok, "mode")) {
			if (!strcmp(eq, "gre"))
				p->mode = L2TUN_MODE_GRE;
			else if (!strcmp(eq, "vxlan"))
				p->mode = L2TUN_MODE_VXLAN;
			else
				rc = -EINVAL;
		} else if (!strcmp(tok, "srcmac")) {
			if (!mac_pton(eq, mac))
				rc = -EINVAL;
			else
				ether_addr_copy(p->src_mac, mac);
		} else if (!strcmp(tok, "dstmac")) {
			if (!mac_pton(eq, mac))
				rc = -EINVAL;
			else
				ether_addr_copy(p->dst_mac, mac);
		} else if (!strcmp(tok, "srcip")) {
			if (in4_pton(eq, -1, p->src_ip, -1, NULL)) {
				p->ip_ver = 4;
			} else if (in6_pton(eq, -1, p->src_ip, -1, NULL)) {
				p->ip_ver = 6;
			} else {
				rc = -EINVAL;
			}
		} else if (!strcmp(tok, "dstip")) {
			if (in4_pton(eq, -1, p->dst_ip, -1, NULL)) {
				if (p->ip_ver && p->ip_ver != 4)
					rc = -EINVAL;
				p->ip_ver = 4;
			} else if (in6_pton(eq, -1, p->dst_ip, -1, NULL)) {
				if (p->ip_ver && p->ip_ver != 6)
					rc = -EINVAL;
				p->ip_ver = 6;
			} else {
				rc = -EINVAL;
			}
		} else if (!strcmp(tok, "key")) {
			if (kstrtou32(eq, 0, &p->key))
				rc = -EINVAL;
		} else if (!strcmp(tok, "vni")) {
			if (kstrtou32(eq, 0, &p->vni) || p->vni > 0xffffff)
				rc = -EINVAL;
		} else {
			rc = -EINVAL;
		}
		if (rc)
			return rc;
	}
	return 0;
}

static bool l2tun_peer_matches(const struct l2tun_peer *p, u8 mode, u32 key, u32 vni);

static ssize_t peer_store_common(struct device *d, int idx,
				 const char *buf, size_t len)
{
	struct net_device *dev = l2tun_dev_from_attr(d);
	struct l2tun_priv *priv = netdev_priv(dev);
	struct l2tun_peer p;
	struct l2tun_priv *other;
	char *copy;
	unsigned long flags;
	int ret;

	/* Change just the live bit, never reconstruct a peer from a diagnostic
	 * dump (which omits its source address and L2 template). */
	if (sysfs_streq(buf, "active=0") || sysfs_streq(buf, "active=1")) {
		spin_lock_irqsave(&priv->lock, flags);
		priv->peer[idx].active = buf[7] == '1';
		spin_unlock_irqrestore(&priv->lock, flags);
		return len;
	}
	copy = kstrndup(buf, len, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;
	ret = l2tun_parse_peer(&p, copy);
	kfree(copy);
	if (ret)
		return ret;
	p.slot = idx;
	mutex_lock(&l2tun_devs_lock);
	list_for_each_entry(other, &l2tun_devs, list) {
		if (other != priv &&
		    (l2tun_peer_matches(&other->peer[0], p.mode, p.key, p.vni) ||
		     l2tun_peer_matches(&other->peer[1], p.mode, p.key, p.vni))) {
			mutex_unlock(&l2tun_devs_lock);
			return -EEXIST;
		}
	}
	spin_lock_irqsave(&priv->lock, flags);
	priv->peer[idx] = p;
	spin_unlock_irqrestore(&priv->lock, flags);
	mutex_unlock(&l2tun_devs_lock);
	return len;
}

static ssize_t peer0_store(struct device *d, struct device_attribute *attr,
			   const char *buf, size_t len)
{
	(void)attr;
	return peer_store_common(d, 0, buf, len);
}
static ssize_t peer1_store(struct device *d, struct device_attribute *attr,
			   const char *buf, size_t len)
{
	(void)attr;
	return peer_store_common(d, 1, buf, len);
}
static ssize_t peer_show_common(struct device *d, int idx, char *buf)
{
	struct l2tun_priv *priv = netdev_priv(l2tun_dev_from_attr(d));
	struct l2tun_peer p;
	unsigned long flags;

	spin_lock_irqsave(&priv->lock, flags);
	p = priv->peer[idx];
	spin_unlock_irqrestore(&priv->lock, flags);
	if (p.ip_ver == 6)
		return sysfs_emit(buf, "active=%u mode=%s ipver=%u key=%u vni=%u dstip=%pI6c\n",
				  p.active, p.mode == L2TUN_MODE_GRE ? "gre" :
				  p.mode == L2TUN_MODE_VXLAN ? "vxlan" : "none",
				  p.ip_ver, p.key, p.vni, (const void *)p.dst_ip);
	if (p.ip_ver == 4)
		return sysfs_emit(buf, "active=%u mode=%s ipver=%u key=%u vni=%u dstip=%pI4\n",
				  p.active, p.mode == L2TUN_MODE_GRE ? "gre" :
				  p.mode == L2TUN_MODE_VXLAN ? "vxlan" : "none",
				  p.ip_ver, p.key, p.vni, (const void *)p.dst_ip);
	return sysfs_emit(buf, "active=%u mode=%s ipver=%u key=%u vni=%u\n",
			  p.active, p.mode == L2TUN_MODE_GRE ? "gre" :
			  p.mode == L2TUN_MODE_VXLAN ? "vxlan" : "none",
			  p.ip_ver, p.key, p.vni);
}
static ssize_t peer0_show(struct device *d, struct device_attribute *attr, char *buf)
{
	(void)attr;
	return peer_show_common(d, 0, buf);
}
static ssize_t peer1_show(struct device *d, struct device_attribute *attr, char *buf)
{
	(void)attr;
	return peer_show_common(d, 1, buf);
}
static DEVICE_ATTR(peer0, 0644, peer0_show, peer0_store);
static DEVICE_ATTR(peer1, 0644, peer1_show, peer1_store);

static struct attribute *l2tun_attrs[] = {
	&dev_attr_lower.attr,
	&dev_attr_protection.attr,
	&dev_attr_inject.attr,
	&dev_attr_decap.attr,
	&dev_attr_peer0.attr,
	&dev_attr_peer1.attr,
	NULL,
};
static const struct attribute_group l2tun_attr_group = {
	.attrs = l2tun_attrs,
};

static bool l2tun_peer_matches(const struct l2tun_peer *p, u8 mode,
			       u32 key, u32 vni)
{
	if (!p->mode || p->mode != mode)
		return false;
	if (mode == L2TUN_MODE_GRE)
		return p->key == key;
	if (mode == L2TUN_MODE_VXLAN)
		return p->vni == vni;
	return false;
}

static bool l2tun_wg_dev(const struct net_device *dev)
{
	return dev && dev->rtnl_link_ops &&
		!strcmp(dev->rtnl_link_ops->kind, "wireguard") &&
		!strcmp(dev->name, "wavetail-wg");
}

/* Match the peer's transport-mode IPsec ESP SA (RFC 4303 §3, RFC 4106
 * AES-GCM, reqid allocated per peer/slot/mode). */
static bool l2tun_esp(const struct xfrm_state *x, const struct l2tun_peer *p, bool rx)
{
	size_t len = p->ip_ver == 6 ? 16 : 4;

	return x && x->id.proto == IPPROTO_ESP &&
		x->props.mode == XFRM_MODE_TRANSPORT && x->aead &&
		!strcmp(x->aead->alg_name, "rfc4106(gcm(aes))") &&
		x->props.family == (p->ip_ver == 6 ? AF_INET6 : AF_INET) &&
		x->props.reqid == 18000 + 2 * p->slot + (p->mode == L2TUN_MODE_VXLAN) &&
		!memcmp(&x->props.saddr, rx ? p->dst_ip : p->src_ip, len) &&
		!memcmp(&x->id.daddr, rx ? p->src_ip : p->dst_ip, len);
}

static bool l2tun_endpoint_matches(const struct l2tun_peer *p, const struct sk_buff *skb)
{
	if (skb->protocol == htons(ETH_P_IPV6))
		return p->ip_ver == 6 &&
			!memcmp(p->dst_ip, &ipv6_hdr(skb)->saddr, 16) &&
			!memcmp(p->src_ip, &ipv6_hdr(skb)->daddr, 16);
	return p->ip_ver == 4 &&
		!memcmp(p->dst_ip, &ip_hdr(skb)->saddr, 4) &&
		!memcmp(p->src_ip, &ip_hdr(skb)->daddr, 4);
}

/* PRE_ROUTING runs again after transport ESP decapsulation. The normal
 * INPUT policy check is still ahead of us, so enforce it here as well. */
/* Verify an inbound protected frame came from the expected peer and was
 * authenticated by ESP (RFC 4303 §3/§3.4) or the WireGuard device. */
static bool l2tun_authenticated(struct sk_buff *skb, enum l2tun_protection protection,
				 const struct l2tun_peer *p)
{
	if (protection == L2TUN_WG)
		return l2tun_wg_dev(skb->dev);
	if (protection != L2TUN_IPSEC || !secpath_exists(skb) ||
	    skb_sec_path(skb)->len != 1 || !l2tun_esp(xfrm_input_state(skb), p, true))
		return false;
	return skb->protocol == htons(ETH_P_IPV6) ?
		xfrm6_policy_check(NULL, XFRM_POLICY_IN, skb) :
		xfrm4_policy_check(NULL, XFRM_POLICY_IN, skb);
}

static struct net_device *l2tun_find_dev(struct sk_buff *skb, u8 mode, u32 key, u32 vni)
{
	struct l2tun_priv *priv;
	struct net_device *found = NULL;

	rcu_read_lock();
	list_for_each_entry_rcu(priv, &l2tun_devs, list) {
		unsigned long flags;
		bool match = false, endpoint = false;
		struct l2tun_peer peer;
		enum l2tun_protection protection = READ_ONCE(priv->protection);
		int i;

		spin_lock_irqsave(&priv->lock, flags);
		for (i = 0; i < ARRAY_SIZE(priv->peer); i++) {
			if (!l2tun_peer_matches(&priv->peer[i], mode, key, vni))
				continue;
			match = true;
			/* BFD selects TX only. A peer can still have downlink
			 * traffic in flight during a handover. */
			if (l2tun_endpoint_matches(&priv->peer[i], skb)) {
				peer = priv->peer[i];
				endpoint = true;
			}
		}
		spin_unlock_irqrestore(&priv->lock, flags);
		if (match) {
			if (!netif_running(priv->dev) ||
			    (protection && (!endpoint || !l2tun_authenticated(skb, protection, &peer)))) {
				found = ERR_PTR(-EACCES);
				break;
			}
			found = priv->dev;
			dev_hold(found);
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static int l2tun_clear_encap(struct sk_buff *skb)
{
	if (skb_is_gso(skb)) {
		if (skb_unclone(skb, GFP_ATOMIC))
			return -ENOMEM;
		skb_shinfo(skb)->gso_type &=
			~(NETIF_F_GSO_ENCAP_ALL >> NETIF_F_GSO_SHIFT);
	}
	skb->encapsulation = 0;
	return 0;
}

static void l2tun_deliver_skb(struct net_device *dev, struct sk_buff *skb)
{
	skb->dev = dev;
	skb->protocol = eth_type_trans(skb, dev);
	skb_reset_network_header(skb);
	skb_postpull_rcsum(skb, eth_hdr(skb), ETH_HLEN);
	netif_receive_skb(skb);
}

static void l2tun_reasm_reset_locked(struct l2tun_raw_reasm *r)
{
	kfree(r->data);
	kfree(r->got);
	r->data = NULL;
	r->got = NULL;
	r->id = 0;
	r->total = 0;
	r->flow = 0;
	r->received = 0;
	r->last = 0;
	r->used = false;
}

static void l2tun_reasm_clear(struct l2tun_priv *priv)
{
	int i;

	spin_lock_bh(&priv->lock);
	for (i = 0; i < L2TUN_RAW_SLOTS; i++)
		l2tun_reasm_reset_locked(&priv->reasm[i]);
	spin_unlock_bh(&priv->lock);
}

static int l2tun_stop(struct net_device *dev)
{
	l2tun_reasm_clear(netdev_priv(dev));
	return 0;
}

static void l2tun_uninit(struct net_device *dev)
{
	l2tun_reasm_clear(netdev_priv(dev));
}

static bool l2tun_raw_chunked(struct sk_buff *skb)
{
	struct ethhdr *eth;
	const u8 *p;
	u16 off, total;
	unsigned int chunk_len;

	if (unlikely(skb->len < ETH_HLEN + L2TUN_RAW_HDR_LEN ||
		     !pskb_may_pull(skb, ETH_HLEN + L2TUN_RAW_HDR_LEN)))
		return false;
	eth = (struct ethhdr *)skb->data;
	if (unlikely(eth->h_proto != L2TUN_RAW_ETH_P))
		return false;
	p = skb->data + ETH_HLEN;
	if (likely(p[0] != 0x57 || p[1] != 0x43))
		return false;
	off = get_unaligned_be16(p + 6);
	total = get_unaligned_be16(p + 8);
	chunk_len = skb->len - ETH_HLEN - L2TUN_RAW_HDR_LEN;
	return total && total <= L2TUN_RAW_MAX_FRAME &&
	       off + chunk_len <= total && chunk_len;
}

/* Consume one downlink raw-split chunk. Returns a complete Ethernet frame
 * once all bytes are present, otherwise NULL (chunk consumed). */
/* Reassemble AP raw-split chunks (custom 10-byte WC header: id, 16-bit flow
 * hash, offset, total; 0x88B5 payload is a raw 802.11 MPDU per 802.11-2020
 * §9.3.2.1.1). Returns the complete Ethernet frame once all bytes arrive. */
static struct sk_buff *l2tun_reasm_push(struct l2tun_priv *priv,
					struct sk_buff *skb,
					struct net_device *inject)
{
	struct l2tun_raw_reasm *slot = NULL, *oldest = NULL;
	struct ethhdr *eth;
	const u8 *p;
	u8 eth_copy[ETH_HLEN];
	u16 id, off, total;
	u16 flow;
	unsigned int chunk_len, need_got;
	int i, copy_len;

	if (!pskb_may_pull(skb, ETH_HLEN + L2TUN_RAW_HDR_LEN))
		goto drop;
	eth = (struct ethhdr *)skb->data;
	memcpy(eth_copy, eth, ETH_HLEN);
	p = skb->data + ETH_HLEN;
	if (p[0] != 0x57 || p[1] != 0x43 || eth->h_proto != L2TUN_RAW_ETH_P)
		goto drop;
	id = get_unaligned_be16(p + 2);
	flow = get_unaligned_be16(p + 4);
	off = get_unaligned_be16(p + 6);
	total = get_unaligned_be16(p + 8);
	chunk_len = skb->len - ETH_HLEN - L2TUN_RAW_HDR_LEN;
	if (!total || total > L2TUN_RAW_MAX_FRAME || off + chunk_len > total ||
	    !chunk_len)
		goto drop;
	need_got = (total + 7) / 8;
	spin_lock_bh(&priv->lock);
	for (i = 0; i < L2TUN_RAW_SLOTS; i++) {
		struct l2tun_raw_reasm *r = &priv->reasm[i];

		if (r->used && time_after(jiffies, r->last + L2TUN_RAW_TIMEOUT))
			l2tun_reasm_reset_locked(r);
		if (!r->used)
			continue;
		if (!oldest || time_after(oldest->last, r->last))
			oldest = r;
		if (r->id == id && r->flow == flow && r->total == total) {
			slot = r;
			if (off == 0) {
				memset(r->got, 0, need_got);
				r->received = 0;
			}
			break;
		}
	}
	if (!slot) {
		for (i = 0; i < L2TUN_RAW_SLOTS; i++) {
			if (!priv->reasm[i].used) {
				slot = &priv->reasm[i];
				break;
			}
		}
		if (!slot)
			slot = oldest;
		if (!slot)
			goto unlock_drop;
		if (slot->used)
			l2tun_reasm_reset_locked(slot);
		slot->data = kzalloc(total, GFP_ATOMIC);
		slot->got = kzalloc(need_got, GFP_ATOMIC);
		if (!slot->data || !slot->got) {
			l2tun_reasm_reset_locked(slot);
			goto unlock_drop;
		}
		slot->id = id;
		slot->total = total;
		slot->flow = flow;
		slot->used = true;
	}
	if (slot->got) {
		copy_len = skb_copy_bits(skb, ETH_HLEN + L2TUN_RAW_HDR_LEN,
					 slot->data + off, chunk_len);
		if (copy_len)
			goto unlock_drop;
		for (i = 0; i < (int)chunk_len; i++) {
			unsigned int pos = off + i;
			u8 bit = 1u << (pos & 7);

			if (!(slot->got[pos >> 3] & bit)) {
				slot->got[pos >> 3] |= bit;
				slot->received++;
			}
		}
		slot->last = jiffies;
	}
	if (slot->received == slot->total) {
		u8 *data = slot->data;
		u8 *got = slot->got;
		u16 full_len = slot->total;
		struct sk_buff *out;

		slot->used = false;
		slot->data = NULL;
		slot->got = NULL;
		slot->id = 0;
		slot->total = 0;
		slot->flow = 0;
		slot->received = 0;
		slot->last = 0;
		spin_unlock_bh(&priv->lock);
		out = netdev_alloc_skb(inject, ETH_HLEN + full_len + NET_IP_ALIGN);
		if (out) {
			u8 *dst = skb_put(out, ETH_HLEN + full_len);

			memcpy(dst, eth_copy, ETH_HLEN);
			memcpy(dst + ETH_HLEN, data, full_len);
			out->dev = inject;
			out->protocol = ((struct ethhdr *)dst)->h_proto;
			skb_reset_mac_header(out);
			skb_reset_network_header(out);
		}
		kfree(data);
		kfree(got);
		dev_kfree_skb_any(skb);
		return out;
	}
	spin_unlock_bh(&priv->lock);
	dev_kfree_skb_any(skb);
	return NULL;
unlock_drop:
	spin_unlock_bh(&priv->lock);
drop:
	dev_kfree_skb_any(skb);
	return NULL;
}

static void l2tun_deliver(struct l2tun_priv *priv, struct sk_buff *skb,
			  unsigned int frag_pull)
{
	struct net_device *dev = priv->dev;
	struct net_device *inject;
	unsigned long flags;

	if (READ_ONCE(priv->protection)) {
		skb_scrub_packet(skb, true);
		__vlan_hwaccel_clear_tag(skb);
		skb_clear_hash(skb);
		if (!skb_is_gso(skb)) {
			skb->ip_summed = CHECKSUM_NONE;
			skb->csum_level = 0;
			skb_reset_transport_header(skb);
		}
	}

	/* UDP GRO on the outer VXLAN socket can aggregate several complete
	 * tunnel packets into a frag_list. The head skb has its outer headers
	 * already pulled, while each frag still starts at the VXLAN header.
	 * Split them back into individual inner Ethernet frames before
	 * forwarding. GRE GRO uses a TCP frag_list instead and is handled by
	 * skb_gso_segment() below. */
	if (skb_is_gso(skb) &&
	    (skb_shinfo(skb)->gso_type & SKB_GSO_FRAGLIST) &&
	    skb_shinfo(skb)->frag_list && frag_pull) {
		struct sk_buff *frag = skb_shinfo(skb)->frag_list;
		unsigned int frag_total = 0;

		skb_shinfo(skb)->frag_list = NULL;
		while (frag) {
			struct sk_buff *next = frag->next;

			frag->next = NULL;
			frag_total += frag->len;
			frag->encapsulation = 0;
			frag->ip_summed = CHECKSUM_NONE;
			frag->csum = 0;
			frag->csum_level = 0;
			if (!pskb_may_pull(frag, frag_pull + ETH_HLEN)) {
				kfree_skb(frag);
				frag = next;
				continue;
			}
			skb_pull(frag, frag_pull);
			if (frag->len < ETH_HLEN) {
				kfree_skb(frag);
				frag = next;
				continue;
			}
			l2tun_deliver(priv, frag, 0);
			frag = next;
		}
		skb->data_len -= frag_total;
		skb->len -= frag_total;
		skb_shinfo(skb)->gso_size = 0;
		skb_shinfo(skb)->gso_segs = 0;
		skb_shinfo(skb)->gso_type = 0;
		skb->encapsulation = 0;
		skb->ip_summed = CHECKSUM_NONE;
		skb->csum = 0;
		skb->csum_level = 0;
		if (skb->len < ETH_HLEN) {
			kfree_skb(skb);
			return;
		}
		l2tun_deliver(priv, skb, 0);
		return;
	}

	if (skb->len < ETH_HLEN) {
		kfree_skb(skb);
		return;
	}
	if (l2tun_clear_encap(skb)) {
		kfree_skb(skb);
		return;
	}

	spin_lock_irqsave(&priv->lock, flags);
	inject = priv->inject;
	if (inject)
		dev_hold(inject);
	spin_unlock_irqrestore(&priv->lock, flags);

	dev_sw_netstats_rx_add(dev, skb->len);
	skb_scrub_packet(skb, false);

	if (inject) {
		if (unlikely(l2tun_raw_chunked(skb))) {
			skb = l2tun_reasm_push(priv, skb, inject);
			if (!skb) {
				dev_put(inject);
				return;
			}
		}
		if (skb_is_gso(skb)) {
			if (skb_linearize(skb)) {
				dev_put(inject);
				kfree_skb(skb);
				return;
			}
			skb_shinfo(skb)->gso_size = 0;
			skb_shinfo(skb)->gso_segs = 0;
			skb_shinfo(skb)->gso_type = 0;
		}
		skb->dev = inject;
		skb->protocol = ((struct ethhdr *)skb->data)->h_proto;
		skb->ip_summed = CHECKSUM_NONE;
		skb->queue_mapping = 0;
		skb_reset_mac_header(skb);
		skb_set_network_header(skb, ETH_HLEN);
		dev_queue_xmit(skb);
		dev_put(inject);
		return;
	}

	/* Incoming VXLAN/GRE GRO can coalesce several inner TCP segments into
	 * one GSO skb. Bridge/Wi-Fi forwarding cannot transmit that as a single
	 * oversized Ethernet frame, so segment it back to MSS-sized frames. */
	if (skb_is_gso(skb)) {
		struct sk_buff *segs, *next;

		skb->dev = dev;
		skb_reset_mac_header(skb);
		skb_set_network_header(skb, ETH_HLEN);
		skb_reset_mac_len(skb);
		skb->protocol = ((struct ethhdr *)skb->data)->h_proto;
		segs = skb_gso_segment(skb, 0);
		if (!IS_ERR_OR_NULL(segs)) {
			consume_skb(skb);
			for (; segs; segs = next) {
				next = segs->next;
				segs->next = NULL;
				l2tun_deliver_skb(dev, segs);
			}
			return;
		}
		if (net_ratelimit())
			pr_info("l2tun: gso segment failed len=%u gso_size=%u gso_type=%x proto=%x err=%ld\n",
				skb->len, skb_shinfo(skb)->gso_size,
				skb_shinfo(skb)->gso_type, ntohs(skb->protocol),
				IS_ERR(segs) ? PTR_ERR(segs) : 0);
		kfree_skb(skb);
		return;
	}
	l2tun_deliver_skb(dev, skb);
}

static unsigned int l2tun_decap_l3(struct sk_buff *skb, int l3_len, u8 proto)
{
	struct net_device *dev;

	if (proto == IPPROTO_GRE) {
		struct gre_base_hdr *gh;
		u16 flags;
		u32 key = 0;
		int ghlen = sizeof(*gh);

		if (!pskb_may_pull(skb, l3_len + sizeof(*gh)))
			return NF_ACCEPT;
		gh = (struct gre_base_hdr *)(skb->data + l3_len);
		if (gh->protocol != htons(ETH_P_TEB))
			return NF_ACCEPT;
		flags = ntohs(gh->flags);
		if (flags & ~0x2000)
			return NF_ACCEPT;
		if (flags & 0x2000) {
			if (!pskb_may_pull(skb, l3_len + sizeof(*gh) + 4))
				return NF_ACCEPT;
			key = get_unaligned_be32(skb->data + l3_len + sizeof(*gh));
			ghlen += 4;
		}
		dev = l2tun_find_dev(skb, L2TUN_MODE_GRE, key, 0);
		if (IS_ERR(dev))
			return NF_DROP;
		if (!dev)
			return NF_ACCEPT;
		if (!pskb_may_pull(skb, l3_len + ghlen + ETH_HLEN)) {
			dev_put(dev);
			return NF_ACCEPT;
		}
		skb_pull(skb, l3_len + ghlen);
		l2tun_deliver(netdev_priv(dev), skb, 0);
		dev_put(dev);
		return NF_STOLEN;
	}

	if (proto == IPPROTO_UDP) {
		struct udphdr *uh;
		u8 *vx;
		u32 vni;

		if (!pskb_may_pull(skb, l3_len + sizeof(*uh)))
			return NF_ACCEPT;
		uh = (struct udphdr *)(skb->data + l3_len);
		if (uh->dest != htons(4789))
			return NF_ACCEPT;
		if (!pskb_may_pull(skb, l3_len + sizeof(*uh) + 8))
			return NF_ACCEPT;
		vx = skb->data + l3_len + sizeof(*uh);
		if (!(vx[0] & 0x08))
			return NF_ACCEPT;
		vni = ((u32)vx[4] << 16) | ((u32)vx[5] << 8) | vx[6];
		dev = l2tun_find_dev(skb, L2TUN_MODE_VXLAN, 0, vni);
		if (IS_ERR(dev))
			return NF_DROP;
		if (!dev)
			return NF_ACCEPT;
		uh = (struct udphdr *)(skb->data + l3_len);
		/* A generic outer UDP aggregate may contain multiple VNIs. */
		if (READ_ONCE(((struct l2tun_priv *)netdev_priv(dev))->protection) &&
		    (vx[0] != 0x08 || vx[1] || vx[2] || vx[3] || vx[7] ||
		     (!skb_is_gso(skb) && ntohs(uh->len) != skb->len - l3_len) ||
		     (skb->protocol == htons(ETH_P_IPV6) && !uh->check))) {
			dev_put(dev);
			return NF_DROP;
		}
		if (!pskb_may_pull(skb, l3_len + sizeof(*uh) + 8 + ETH_HLEN)) {
			dev_put(dev);
			return NF_ACCEPT;
		}
		skb_pull(skb, l3_len + sizeof(*uh) + 8);
		l2tun_deliver(netdev_priv(dev), skb, 8);
		dev_put(dev);
		return NF_STOLEN;
	}
	return NF_ACCEPT;
}

static unsigned int l2tun_nf4_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	(void)priv;
	(void)state;
	struct iphdr *iph;
	int ihl;
	u8 proto;

	if (!pskb_may_pull(skb, sizeof(*iph)))
		return NF_ACCEPT;
	iph = (struct iphdr *)skb->data;
	if (iph->version != 4)
		return NF_ACCEPT;
	ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return NF_ACCEPT;
	if (iph->frag_off & htons(IP_OFFSET | IP_MF))
		return NF_ACCEPT;
	proto = iph->protocol;
	if (proto != IPPROTO_GRE && proto != IPPROTO_UDP)
		return NF_ACCEPT;
	if (!pskb_may_pull(skb, ihl))
		return NF_ACCEPT;
	return l2tun_decap_l3(skb, ihl, proto);
}

/* Walk IPv6 extension headers (RFC 8200 §4) to the upper-layer header.
 * Linux ip6gretap inserts a destination-options header for encaplimit by
 * default, so the GRE/UDP header is not always at offset 40. */
static int l2tun_ipv6_l4_offset(struct sk_buff *skb, u8 *proto)
{
	size_t off = sizeof(struct ipv6hdr);
	u8 nexthdr;
	int i;

	if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
		return -1;
	nexthdr = ipv6_hdr(skb)->nexthdr;
	for (i = 0; i < 8; i++) {
		const u8 *hdr;
		size_t len;

		switch (nexthdr) {
		case IPPROTO_HOPOPTS:
		case IPPROTO_ROUTING:
		case IPPROTO_DSTOPTS:
			if (!pskb_may_pull(skb, off + 2))
				return -1;
			hdr = skb->data + off;
			len = ((size_t)hdr[1] + 1) * 8;
			nexthdr = hdr[0];
			off += len;
			break;
		case IPPROTO_FRAGMENT:
			if (!pskb_may_pull(skb, off + sizeof(struct frag_hdr)))
				return -1;
			hdr = skb->data + off;
			nexthdr = hdr[0];
			off += sizeof(struct frag_hdr);
			break;
		case IPPROTO_AH:
			if (!pskb_may_pull(skb, off + 2))
				return -1;
			hdr = skb->data + off;
			len = ((size_t)hdr[1] + 2) * 4;
			nexthdr = hdr[0];
			off += len;
			break;
		default:
			if (!pskb_may_pull(skb, off))
				return -1;
			*proto = nexthdr;
			return (int)off;
		}
	}
	return -1;
}

static unsigned int l2tun_nf6_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *state)
{
	(void)priv;
	(void)state;
	struct ipv6hdr *ip6;
	u8 proto;
	int l3_len;

	if (!pskb_may_pull(skb, sizeof(*ip6)))
		return NF_ACCEPT;
	ip6 = (struct ipv6hdr *)skb->data;
	if (ip6->version != 6)
		return NF_ACCEPT;
	l3_len = l2tun_ipv6_l4_offset(skb, &proto);
	if (l3_len < 0)
		return NF_ACCEPT;
	if (proto != IPPROTO_GRE && proto != IPPROTO_UDP)
		return NF_ACCEPT;
	return l2tun_decap_l3(skb, l3_len, proto);
}

static const struct nf_hook_ops l2tun_nf4_ops = {
	.hook = l2tun_nf4_hook,
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_PRE_ROUTING,
	.priority = NF_IP_PRI_FIRST,
};

static const struct nf_hook_ops l2tun_nf6_ops = {
	.hook = l2tun_nf6_hook,
	.pf = NFPROTO_IPV6,
	.hooknum = NF_INET_PRE_ROUTING,
	.priority = NF_IP6_PRI_FIRST,
};

/* Select the active peer for a client source MAC using the same FNV-1a
 * hash as the controller's `ha::mac_hash_index`/shard hash; matches the
 * split-MAC flow hash protocol used by dp_protocol. */
static bool l2tun_select_peer(struct l2tun_priv *priv, const u8 *src_mac,
			      struct l2tun_peer *out)
{
	unsigned long flags;
	struct l2tun_peer p0, p1;
	u32 h = 2166136261u;
	int i, idx = -1;

	spin_lock_irqsave(&priv->lock, flags);
	p0 = priv->peer[0];
	p1 = priv->peer[1];
	spin_unlock_irqrestore(&priv->lock, flags);

	if (p0.active && p1.active) {
		for (i = 0; i < ETH_ALEN; i++)
			h = (h ^ src_mac[i]) * 16777619u;
		idx = h & 1;
	} else if (p0.active) {
		idx = 0;
	} else if (p1.active) {
		idx = 1;
	}
	if (idx < 0)
		return false;
	*out = idx ? p1 : p0;
	return out->mode && out->ip_ver &&
		(READ_ONCE(priv->protection) || is_valid_ether_addr(out->dst_mac));
}

/* Protected packets use the same GRE/VXLAN template and peer selection, but
 * never submit the Ethernet header to the physical NIC. No plain fallback
 * during a rekey, lost policy, route change or WireGuard link deletion.
 * ESP path checks the peer SA (RFC 4303 §3, RFC 4106) before xfrm_output. */
static void l2tun_protected_xmit(struct sk_buff *skb, struct net_device *dev,
				  enum l2tun_protection protection, int l3_len,
				  const struct l2tun_peer *p)
{
	struct net *net = dev_net(dev);
	struct dst_entry *dst;
	bool v6 = skb->protocol == htons(ETH_P_IPV6);
	__be16 port = 0;

	skb_reset_mac_header(skb);
	skb_pull(skb, ETH_HLEN);
	skb_scrub_packet(skb, true);
	skb_orphan(skb);
	skb_clear_hash(skb);
	__vlan_hwaccel_clear_tag(skb);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, l3_len);
	skb->encapsulation = 0;
	skb->mac_len = 0;
	memset(skb->cb, 0, sizeof(skb->cb));
	if (protection == L2TUN_WG) {
		struct net_device *wg = dev_get_by_name(net, "wavetail-wg");

		if (!l2tun_wg_dev(wg) || !netif_running(wg) || skb->len > READ_ONCE(wg->mtu)) {
			if (wg)
				dev_put(wg);
			goto drop;
		}
		skb->dev = wg;
		dev_sw_netstats_tx_add(dev, 1, skb->len);
		dev_queue_xmit(skb);
		dev_put(wg);
		return;
	}
	if (protection != L2TUN_IPSEC)
		goto drop;
	if ((v6 ? ipv6_hdr(skb)->nexthdr : ip_hdr(skb)->protocol) == IPPROTO_UDP)
		port = htons(4789);
	if (v6) {
		struct flowi6 flow = {
			.saddr = ipv6_hdr(skb)->saddr, .daddr = ipv6_hdr(skb)->daddr,
			.flowi6_proto = ipv6_hdr(skb)->nexthdr,
			.fl6_sport = port, .fl6_dport = port,
		};
		if (!port)
			flow.fl6_gre_key = htonl(p->key);
		dst = ip6_dst_lookup_flow(net, NULL, &flow, NULL);
		if (IS_ERR(dst))
			goto drop;
	} else {
		struct flowi4 flow = {
			.saddr = ip_hdr(skb)->saddr, .daddr = ip_hdr(skb)->daddr,
			.flowi4_proto = ip_hdr(skb)->protocol,
			.fl4_sport = port, .fl4_dport = port,
		};
		struct rtable *rt;

		if (!port)
			flow.fl4_gre_key = htonl(p->key);
		rt = ip_route_output_flow(net, &flow, NULL);
		if (IS_ERR(rt))
			goto drop;
		dst = &rt->dst;
	}
	if (!l2tun_esp(dst->xfrm, p, false) || dst->error || dst->dev == dev) {
		dst_release(dst);
		goto drop;
	}
	skb_dst_set(skb, dst);
	skb->dev = dst->dev;
	dev_sw_netstats_tx_add(dev, 1, skb->len);
	/* Hand the verified transform directly to XFRM. LOCAL_OUT runs on
	 * the resulting ESP packet; no hook can reroute the plaintext. */
	xfrm_output(NULL, skb);
	return;
drop:
	dev_core_stats_tx_dropped_inc(dev);
	dev_kfree_skb_any(skb);
}

/* Build and transmit an outer Ethernet/IP/GRE(TEB) or Ethernet/IP/UDP/VXLAN
 * header (RFC 2784 §2.1/§2.4, RFC 7348 §5, RFC 791 §3.1, RFC 8200 §3,
 * RFC 768 checksum) around the inner Ethernet frame. */
static netdev_tx_t l2tun_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct l2tun_priv *priv = netdev_priv(dev);
	struct l2tun_peer p;
	struct net_device *lower;
	unsigned int inner_len, outer_len, l3_len, l4_len = 0;
	u8 *buf;
	struct ethhdr *eth;
	unsigned long flags;

	if (!pskb_may_pull(skb, ETH_HLEN))
		goto drop;
	if (!l2tun_select_peer(priv, skb->data + ETH_ALEN, &p))
		goto drop;

	spin_lock_irqsave(&priv->lock, flags);
	lower = priv->lower;
	if (lower)
		dev_hold(lower);
	spin_unlock_irqrestore(&priv->lock, flags);
	if (!lower)
		goto drop;

	inner_len = skb->len;
	if (skb_is_nonlinear(skb) && skb_linearize(skb))
		goto drop_lower;

	if (p.mode == L2TUN_MODE_GRE) {
		l4_len = p.key ? 8 : 4;
	} else {
		l4_len = sizeof(struct udphdr) + 8; /* VXLAN header */
	}
	l3_len = p.ip_ver == 6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
	outer_len = ETH_HLEN + l3_len + l4_len;

	if (skb_cow_head(skb, outer_len))
		goto drop_lower;
	buf = skb_push(skb, outer_len);

	eth = (struct ethhdr *)buf;
	ether_addr_copy(eth->h_source, is_valid_ether_addr(p.src_mac) ?
			p.src_mac : lower->dev_addr);
	ether_addr_copy(eth->h_dest, p.dst_mac);
	eth->h_proto = htons(p.ip_ver == 6 ? ETH_P_IPV6 : ETH_P_IP);

	if (p.ip_ver == 6) {
		struct ipv6hdr *ip6 = (struct ipv6hdr *)(buf + ETH_HLEN);
		memset(ip6, 0, sizeof(*ip6));
		ip6->version = 6;
		ip6->payload_len = htons(l4_len + inner_len);
		ip6->nexthdr = p.mode == L2TUN_MODE_GRE ? IPPROTO_GRE : IPPROTO_UDP;
		ip6->hop_limit = 64;
		memcpy(&ip6->saddr, p.src_ip, 16);
		memcpy(&ip6->daddr, p.dst_ip, 16);
	} else {
		struct iphdr *iph = (struct iphdr *)(buf + ETH_HLEN);
		memset(iph, 0, sizeof(*iph));
		iph->version = 4;
		iph->ihl = 5;
		iph->tot_len = htons(sizeof(*iph) + l4_len + inner_len);
		iph->frag_off = htons(0x4000);
		iph->ttl = 64;
		iph->protocol = p.mode == L2TUN_MODE_GRE ? IPPROTO_GRE : IPPROTO_UDP;
		memcpy(&iph->saddr, p.src_ip, 4);
		memcpy(&iph->daddr, p.dst_ip, 4);
		iph->check = 0;
		iph->check = csum_fold(csum_partial(iph, sizeof(*iph), 0));
	}

	if (p.mode == L2TUN_MODE_GRE) {
		u8 *g = buf + ETH_HLEN + l3_len;
		if (p.key) {
			put_unaligned_be16(0x2000, g);
			put_unaligned_be16(ETH_P_TEB, g + 2);
			put_unaligned_be32(p.key, g + 4);
		} else {
			put_unaligned_be16(0, g);
			put_unaligned_be16(ETH_P_TEB, g + 2);
		}
	} else {
		struct udphdr *uh = (struct udphdr *)(buf + ETH_HLEN + l3_len);
		u8 *vx = (u8 *)(uh + 1);
		__wsum sum;

		memset(uh, 0, sizeof(*uh));
		uh->source = htons(4789);
		uh->dest = htons(4789);
		uh->len = htons(8 + 8 + inner_len);
		memset(vx, 0, 8);
		vx[0] = 0x08;
		vx[4] = (p.vni >> 16) & 0xff;
		vx[5] = (p.vni >> 8) & 0xff;
		vx[6] = p.vni & 0xff;

		if (p.ip_ver == 6) {
			struct {
				struct in6_addr s, d;
				__be32 len;
				u8 zero[3];
				u8 proto;
			} __packed ph6;
			memcpy(&ph6.s, p.src_ip, 16);
			memcpy(&ph6.d, p.dst_ip, 16);
			ph6.len = htonl(8 + 8 + inner_len);
			memset(ph6.zero, 0, 3);
			ph6.proto = IPPROTO_UDP;
			sum = csum_partial(&ph6, sizeof(ph6), 0);
		} else {
			struct {
				__be32 s, d;
				u8 zero;
				u8 proto;
				__be16 len;
			} __packed ph4;
			memcpy(&ph4.s, p.src_ip, 4);
			memcpy(&ph4.d, p.dst_ip, 4);
			ph4.zero = 0;
			ph4.proto = IPPROTO_UDP;
			ph4.len = htons(8 + 8 + inner_len);
			sum = csum_partial(&ph4, sizeof(ph4), 0);
		}
		sum = csum_partial(uh, 8 + 8 + inner_len, sum);
		sum = csum_fold(sum);
		if (!sum)
			sum = 0xffff;
		uh->check = sum;
	}

	skb->dev = lower;
	skb->protocol = eth->h_proto;
	skb->ip_summed = CHECKSUM_NONE;
	skb->queue_mapping = 0;
	skb_reset_mac_header(skb);
	skb_set_network_header(skb, ETH_HLEN);
	if (READ_ONCE(priv->protection)) {
		l2tun_protected_xmit(skb, dev, READ_ONCE(priv->protection), l3_len, &p);
		dev_put(lower);
		return NETDEV_TX_OK;
	}
	dev_sw_netstats_tx_add(dev, 1, skb->len);
	dev_queue_xmit(skb);
	dev_put(lower);
	return NETDEV_TX_OK;

drop_lower:
	dev_put(lower);
drop:
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

static const struct net_device_ops l2tun_netdev_ops = {
	.ndo_start_xmit = l2tun_xmit,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_stop = l2tun_stop,
	.ndo_uninit = l2tun_uninit,
};

static void l2tun_setup(struct net_device *dev)
{
	ether_setup(dev);
	dev->priv_flags &= ~IFF_TX_SKB_SHARING;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	dev->netns_local = true;
	dev->lltx = 1;
#else
	dev->features |= NETIF_F_LLTX | NETIF_F_NETNS_LOCAL;
#endif
	dev->needs_free_netdev = true;
	dev->netdev_ops = &l2tun_netdev_ops;
	dev->flags |= IFF_NOARP;
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	dev->hard_header_len = ETH_HLEN;
	dev->mtu = 9000;
	dev->max_mtu = 9000;
	eth_hw_addr_random(dev);
}

static int l2tun_newlink(struct net *src_net, struct net_device *dev,
			 struct nlattr *tb[], struct nlattr *data[],
			 struct netlink_ext_ack *extack)
{
	struct l2tun_priv *priv = netdev_priv(dev);
	int ret;

	(void)src_net;
	(void)tb;
	(void)data;
	(void)extack;
	if (!net_eq(dev_net(dev), &init_net))
		return -EOPNOTSUPP;
	priv->dev = dev;
	spin_lock_init(&priv->lock);
	INIT_LIST_HEAD(&priv->list);
	memset(priv->reasm, 0, sizeof(priv->reasm));
	ret = register_netdevice(dev);
	if (ret)
		return ret;
	ret = sysfs_create_group(&dev->dev.kobj, &l2tun_attr_group);
	if (ret) {
		unregister_netdevice(dev);
		return ret;
	}
	mutex_lock(&l2tun_devs_lock);
	list_add_tail_rcu(&priv->list, &l2tun_devs);
	mutex_unlock(&l2tun_devs_lock);
	return 0;
}

static void l2tun_dellink(struct net_device *dev, struct list_head *head)
{
	struct l2tun_priv *priv = netdev_priv(dev);
	unsigned long flags;
	struct net_device *lower, *inject;

	sysfs_remove_group(&dev->dev.kobj, &l2tun_attr_group);
	mutex_lock(&l2tun_devs_lock);
	list_del_rcu(&priv->list);
	mutex_unlock(&l2tun_devs_lock);
	synchronize_rcu();
	l2tun_clear_decap_locked(dev);
	l2tun_reasm_clear(priv);
	spin_lock_irqsave(&priv->lock, flags);
	lower = priv->lower;
	inject = priv->inject;
	priv->lower = NULL;
	priv->inject = NULL;
	spin_unlock_irqrestore(&priv->lock, flags);
	if (lower)
		dev_put(lower);
	if (inject)
		dev_put(inject);
	unregister_netdevice_queue(dev, head);
}

static struct rtnl_link_ops l2tun_link_ops = {
	.kind = "l2tun",
	.priv_size = sizeof(struct l2tun_priv),
	.setup = l2tun_setup,
	.newlink = l2tun_newlink,
	.dellink = l2tun_dellink,
};

static int __init l2tun_init(void)
{
	int ret;

	INIT_LIST_HEAD(&l2tun_devs);
	mutex_init(&l2tun_devs_lock);

	ret = rtnl_link_register(&l2tun_link_ops);
	if (ret)
		return ret;
	ret = nf_register_net_hook(&init_net, &l2tun_nf4_ops);
	if (ret)
		goto err_link;
	ret = nf_register_net_hook(&init_net, &l2tun_nf6_ops);
	if (ret)
		goto err_nf4;
	return 0;

err_nf4:
	nf_unregister_net_hook(&init_net, &l2tun_nf4_ops);
err_link:
	rtnl_link_unregister(&l2tun_link_ops);
	return ret;
}

static void __exit l2tun_exit(void)
{
	nf_unregister_net_hook(&init_net, &l2tun_nf6_ops);
	nf_unregister_net_hook(&init_net, &l2tun_nf4_ops);
	rtnl_link_unregister(&l2tun_link_ops);
}

module_init(l2tun_init)
module_exit(l2tun_exit)
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Lean L2 GRE/VXLAN tunnel fast path with source-MAC peer hash");

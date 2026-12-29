#ifndef WAVETAIL_TRANSPORT_PEER_H
#define WAVETAIL_TRANSPORT_PEER_H

#include <arpa/inet.h>
#include <stdbool.h>
#include <string.h>

/* Restrict mTLS responses to single tokens before emitting a swanctl or
 * WireGuard record. Treat hostnames and ports as invalid here: the server
 * returns the numeric address of the authenticated connection. IKE
 * authenticates by certificate, so the ipsec reply carries no key at all. */
static inline bool transport_peer_valid(const char *ip, const char *key, bool wg)
{
	struct in_addr v4;
	struct in6_addr v6;
	if (!ip || (inet_pton(AF_INET, ip, &v4) != 1 &&
		    inet_pton(AF_INET6, ip, &v6) != 1))
		return false;
	if (!wg)
		return true;
	return key && strlen(key) == 44 && key[43] == '=' &&
		strchr("AEIMQUYcgkosw048", key[42]) &&
		strspn(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/") == 43 &&
		strspn(key, "A") != 43;
}

#endif

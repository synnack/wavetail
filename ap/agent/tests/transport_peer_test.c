#include "transport_peer.h"
#include <assert.h>

int main(void)
{
	const char *pub = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPA=";
	const char *other_pub = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPM=";
	assert(transport_peer_valid("2001:db8::7", pub, true));
	assert(transport_peer_valid("2001:db8::7", other_pub, true));
	/* IKE authenticates by certificate: the ipsec reply carries no key. */
	assert(transport_peer_valid("192.0.2.1", NULL, false));
	assert(transport_peer_valid("192.0.2.1", "-", false));
	assert(!transport_peer_valid("192.0.2.1;exit", NULL, false));
	assert(!transport_peer_valid("2001:db8::7", "ABC\n[Peer]", true));
	assert(!transport_peer_valid(NULL, NULL, false));
	assert(!transport_peer_valid("2001:db8::7", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", true));
	return 0;
}

#include "transport_peer.h"
#include <assert.h>

int main(void)
{
	const char *psk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	const char *pub = "BCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqA=";
	assert(transport_peer_valid("2001:db8::7", pub, true));
	assert(transport_peer_valid("192.0.2.1", psk, false));
	assert(!transport_peer_valid("192.0.2.1", pub, false));
	assert(!transport_peer_valid("192.0.2.1", psk, true));
	assert(!transport_peer_valid("192.0.2.1;exit", psk, false));
	assert(!transport_peer_valid("2001:db8::7", "ABC\n[Peer]", true));
	assert(!transport_peer_valid("2001:db8::7", NULL, false));
	assert(!transport_peer_valid(NULL, psk, false));
	assert(!transport_peer_valid("2001:db8::7", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", true));
	return 0;
}

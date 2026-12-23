/* pcap_udp_parse() is shared by every tool that captures. Bounds are covered by
 * test_captures(), in each tool's own test.
 */
#include "tool_test.h"

static int payload_offset(const uint8_t *p, int len)
{
	struct pcap_udp_s u;
	return pcap_udp_parse(p, len, &u) < 0 ? -1 : (int)(u.data - p);
}

int main(void)
{
	uint8_t p[14 + 28 + 12 + 188] = { 0 };
	struct pcap_udp_s u;

	/* Ethernet, to a MAC address that starts like a loopback header */
	p[0] = 0x02; p[4] = 0x45;
	uint8_t *ip = p + 14;
	p[12] = 0x08; ip[0] = 0x45; ip[9] = IPPROTO_UDP; ip[25] = 8;
	CHECK(payload_offset(p, sizeof(p)) == 14 + 28);

	ip[9] = IPPROTO_TCP;
	CHECK(payload_offset(p, sizeof(p)) == -1);
	ip[9] = IPPROTO_UDP;
	ip[0] = 0x46; /* IP options */
	CHECK(payload_offset(p, sizeof(p)) == -1);
	ip[0] = 0x60; /* IPv6 */
	CHECK(payload_offset(p, sizeof(p)) == -1);
	ip[0] = 0x45;

	/* RTP is recognised by its length. The payload excludes its header, data doesn't. */
	ip[25] = 8 + 12 + 188;
	CHECK(pcap_udp_parse(p, sizeof(p), &u) == 0);
	CHECK(u.data == ip + 28 && u.dataBytes == 12 + 188);
	CHECK(u.payload == ip + 28 + 12 && u.payloadBytes == 188);

	/* Loopback */
	memset(p, 0, sizeof(p));
	ip = p + 4;
	p[0] = 0x02; ip[0] = 0x45; ip[9] = IPPROTO_UDP; ip[25] = 8;
	CHECK(payload_offset(p, sizeof(p)) == 4 + 28);
	ip[8] = 0x08; /* TTL, lands where the ethernet type would be */
	CHECK(payload_offset(p, sizeof(p)) == 4 + 28);

	memset(p, 0, sizeof(p)); /* Neither */
	CHECK(payload_offset(p, sizeof(p)) == -1);
	CHECK(payload_offset(p, 0) == -1);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

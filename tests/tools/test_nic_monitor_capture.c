/* nic_monitor must find the UDP packet behind both ethernet and MacOS loopback headers, on
 * every platform, and ignore anything truncated or malformed. Its files and SRT urls are
 * wrapped in ethernet headers, so they depend on this too.
 */
#include "tool_test.h"
#include "nic_monitor_pcap.c"

/* Stand-in for the lookup in nic_monitor_di.c. Both functions under test call it once they've
 * found a UDP packet, and stop when it returns NULL.
 */
static int found;
static uint8_t foundIP[20], foundUDP[8];
struct discovered_item_s *discovered_item_findcreate(struct tool_context_s *ctx,
	struct ether_header *ethhdr, struct iphdr *iphdr, struct udphdr *udphdr)
{
	found++;
	memcpy(foundIP, iphdr, sizeof(foundIP));
	memcpy(foundUDP, udphdr, sizeof(foundUDP));
	return NULL;
}

/* The rest of nic_monitor, never reached from here. */
void discovered_item_state_set(struct discovered_item_s *di, unsigned int state) { }
void discovered_item_state_clr(struct discovered_item_s *di, unsigned int state) { }
unsigned int discovered_item_state_get(struct discovered_item_s *di, unsigned int state) { return 0; }
void discovered_item_warningindicators_update(struct tool_context_s *ctx, struct discovered_item_s *di) { }
int display_doc_append_cc_error(struct display_doc_s *doc, uint16_t pid, time_t *when) { return 0; }
struct hash_index_s *hash_index_alloc() { return NULL; }
void hash_index_free(struct hash_index_s *p) { }
int character_replace(char *str, char src, char dst) { return 0; }
void subtract_ms_from_timeval(struct timeval *result, struct timeval *now, unsigned int ms) { }
void scte35_monitor_write(struct discovered_item_s *di, const uint8_t *pkts, uint32_t pktCount) { }
ssize_t nic_monitor_tr101290_write(struct discovered_item_s *di, const uint8_t *pkts, size_t packetCount) { return 0; }
ssize_t ltntstools_h264_codec_metadata_write(void *hdl, const uint8_t *pkt, size_t packetCount, int *complete) { return 0; }
int ltntstools_h264_codec_metadata_query(void *hdl, struct h264_codec_metadata_results_s *result) { return -1; }
ssize_t ltntstools_h265_codec_metadata_write(void *hdl, const uint8_t *pkt, size_t packetCount, int *complete) { return 0; }
int ltntstools_h265_codec_metadata_query(void *hdl, struct h265_codec_metadata_results_s *result) { return -1; }

static struct tool_context_s *ctx;

static void feed_statistics(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	pcap_update_statistics(ctx, hdr, pkt);
}

static void feed_io(const struct pcap_pkthdr *hdr, const u_char *pkt)
{
	pcap_io_process(ctx, hdr, pkt);
}

static int packets_found(capture_feed feed, int link, int udpLength, int captured, int rtp)
{
	found = 0;
	capture(feed, link, udpLength, captured, rtp);
	return found;
}

static void test_headers(capture_feed feed)
{
	const int links[] = { PCAP_UDP_ETHERNET_HEADER_BYTES, PCAP_UDP_LOOPBACK_HEADER_BYTES };

	for (int l = 0; l < 2; l++) {
		const int link = links[l], headers = link + 28;

		CHECK(packets_found(feed, link, 8 + 7 * 188, headers + 7 * 188, 0) == 1);
		CHECK(foundIP[0] == 0x45 && foundIP[9] == IPPROTO_UDP);
		CHECK(((foundUDP[4] << 8) | foundUDP[5]) == 8 + 7 * 188);
		CHECK(packets_found(feed, link, 8 + 12 + 7 * 188, headers + 12 + 7 * 188, 1) == 1);

		/* Truncated: still a stream, and the verbose dumps mustn't read past the end. */
		CHECK(packets_found(feed, link, 8 + 7 * 188, headers + 100, 0) == 1);
		CHECK(packets_found(feed, link, 8 + 7 * 188, headers + 3, 0) == 1);
		CHECK(packets_found(feed, link, 65535, headers, 0) == 1);
		CHECK(packets_found(feed, link, 8 + 12 + 188, headers + 13, 1) == 1);

		/* Malformed */
		CHECK(packets_found(feed, link, 4, headers + 188, 0) == 0);
		for (int i = 1; i < headers; i++)
			CHECK(packets_found(feed, link, 8 + 188, i, 0) == 0);
	}
}

/* The start of file_pktdata in nic_monitor.c, used for files and SRT urls. */
static void test_file_packet(capture_feed feed)
{
	uint8_t pkt[42 + 7 * 188] = {
		0x01, 0x00, 0x5e, 0x01, 0x14, 0x50, 0xac, 0x1f,
		0x6b, 0x77, 0x81, 0xd3, 0x08, 0x00, 0x45, 0x00,
		0x05, 0x40, 0xeb, 0x0d, 0x40, 0x00, 0x05, 0x11,
		0xb9, 0x55, 0xc0, 0xa8, 0x14, 0x50, 0xe3, 0x01,
		0x14, 0x50, 0xd2, 0xb1, 0x0f, 0xa1, 0x05, 0x2c,
		0xf5, 0x29,
	};
	struct pcap_pkthdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = hdr.len = sizeof(pkt);

	found = 0;
	feed(&hdr, pkt);
	CHECK(found == 1);
	CHECK(foundIP[16] == 0xe3 && foundUDP[2] == 0x0f && foundUDP[3] == 0xa1); /* 227.x:4001 */
}

int main(void)
{
	ctx = calloc(1, sizeof(*ctx));
	ctx->verbose = 3; /* Includes the packet dumps */

	test_headers(feed_statistics);
	test_headers(feed_io);
	test_file_packet(feed_statistics);
	test_file_packet(feed_io);

	free(ctx);
	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

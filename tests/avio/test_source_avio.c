/* source-avio reads 7 transport packets at a time. When the last read of a file is
 * shorter than that, it must pass on only the packets it read, not left over data.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "source-avio.h"

static int failures = 0;
static int count, outOfOrder, ended;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static void raw_cb(void *userContext, const uint8_t *pkts, int packetCount, struct timeval *ts)
{
	int first = *(int *)userContext;

	CHECK(packetCount > 0);
	for (int i = 0; i < packetCount; i++) {
		const uint8_t *p = pkts + i * 188;
		if (p[0] != 0x47 || ((p[4] << 8) | p[5]) != first + count)
			outOfOrder++;
		count++;
	}
}

static void status_cb(void *userContext, enum source_avio_status_e status)
{
	if (status == AVIO_STATUS_MEDIA_END)
		__atomic_store_n(&ended, 1, __ATOMIC_SEQ_CST);
}

/* Reads a file of numbered packets, with extra bytes at the end. For RTP, there's a
 * 12 byte header before every 7 packets. first is the number of the first packet
 * we expect back.
 */
static void read_file(int packets, int extraBytes, int rtp, int first)
{
	char fn[] = "/tmp/test_source_avio_XXXXXX";
	int fd = mkstemp(fn);
	FILE *fh = fd >= 0 ? fdopen(fd, "wb") : NULL;
	if (!fh) {
		fprintf(stderr, "FAIL: can't create a temporary file\n");
		exit(1);
	}
	uint8_t b[188];
	for (int i = 0; i < packets; i++) {
		memset(b, 0, sizeof(b));
		b[0] = 0x80;
		if (rtp && i % 7 == 0)
			fwrite(b, 1, 12, fh);
		b[0] = 0x47;
		b[4] = i >> 8;
		b[5] = i & 0xff;
		fwrite(b, 1, sizeof(b), fh);
	}
	fwrite(b, 1, extraBytes, fh);
	fclose(fh);

	count = outOfOrder = 0;
	__atomic_store_n(&ended, 0, __ATOMIC_SEQ_CST);

	struct ltntstools_source_avio_callbacks_s cbs = { 0 };
	cbs.raw = raw_cb;
	cbs.status = status_cb;
	void *hdl = NULL;
	CHECK(ltntstools_source_avio_alloc(&hdl, &first, &cbs, fn) == 0);
	while (hdl && !__atomic_load_n(&ended, __ATOMIC_SEQ_CST))
		usleep(1000);
	ltntstools_source_avio_free(hdl);
	unlink(fn);

	if (count != packets - first || outOfOrder) {
		fprintf(stderr, "FAIL: %d packets + %d bytes, rtp %d: got %d, expected %d, %d out of order\n",
			packets, extraBytes, rtp, count, packets - first, outOfOrder);
		failures++;
	}
}

/* Freeing a source right after opening it, often before its thread has run at all, must
 * still stop the thread. /dev/zero never ends, so a missed request to stop hangs the test.
 */
static void ignore_raw(void *userContext, const uint8_t *pkts, int packetCount, struct timeval *ts) { }
static void ignore_status(void *userContext, enum source_avio_status_e status) { }
static void test_free_after_open(void)
{
	alarm(20);
	for (int i = 0; i < 500; i++) {
		struct ltntstools_source_avio_callbacks_s cbs = { 0 };
		cbs.raw = ignore_raw;
		cbs.status = ignore_status;
		void *hdl = NULL;
		CHECK(ltntstools_source_avio_alloc(&hdl, NULL, &cbs, "/dev/zero") == 0);
		ltntstools_source_avio_free(hdl);
	}
	alarm(0);
}

int main(void)
{
	/* Every possible length of the last read, with and without a partial packet */
	for (int i = 0; i < 7; i++) {
		read_file(70 + i, 0, 0, 0);
		read_file(70 + i, 100, 0, 0);
	}
	read_file(3, 0, 0, 0); /* Shorter than a single read */

	/* RTP: the first 7 packets are used up while detecting it. */
	for (int i = 0; i < 7; i++)
		read_file(70 + i, 0, 1, 7);

	test_free_after_open();

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

/* Copyright LiveTimeNet, Inc. 2026. All Rights Reserved. */

/* Reads the input of both clock inspectors, and finds the transport packets in it. The input doesn't
 * have to start with a packet, and can have bytes missing or added.
 */
#include "clock_inspector_public.h"

#define READ_BYTES (7 * 188)
#define SYNC_BYTES (3 * 188) /* ltntstools_findSyncPosition() needs three packets */

/* Bytes that have been read, but not processed. */
struct input_s
{
	uint8_t buf[SYNC_BYTES + READ_BYTES];
	int length;
	uint64_t position;        /* Of buf[0], in the input */

	int synced;               /* Boolean. buf[0] is the start of a packet */
	int reported;             /* Boolean. The user knows that we're searching */
	uint64_t searchPosition;  /* Where the search started */

	int held;                 /* Boolean. buf[0] is a complete packet, that arrived at heldTime */
	struct timeval heldTime;

	uint64_t packetCount;     /* That were processed */
	uint64_t packetPosition;  /* Of the last one */
	clock_inspector_packet_callback callback;
	void *userContext;
};

static void input_consume(struct input_s *in, int bytes)
{
	in->length -= bytes;
	in->position += bytes;
	memmove(in->buf, in->buf + bytes, in->length);
}

/* Discard anything before the first packet. Returns a boolean, 0 if more input is needed. */
static int input_sync(struct input_s *in)
{
	/* Don't delay a stream that starts with less than three packets, when they look right. */
	if (in->position == 0 && in->length >= 188 && in->length < SYNC_BYTES) {
		int valid = 1;
		for (int i = 0; i + 188 <= in->length; i += 188) {
			valid &= ltntstools_sync_present(in->buf + i);
		}
		in->synced = valid;
	}

	while (!in->synced && in->length >= SYNC_BYTES) {
		/* This only checks the first 188 positions. */
		int offset = ltntstools_findSyncPosition(in->buf, in->length);
		in->synced = offset >= 0;

		if (offset != 0 && !in->reported) {
			printf("!SYNC No transport packet at position %" PRIu64 ", searching for the next one\n", in->position);
			in->reported = 1;
		}
		input_consume(in, offset >= 0 ? offset : 188);
	}

	if (in->synced && in->reported) {
		printf("!SYNC Found transport packets at position %" PRIu64 ", skipped %" PRIu64 " bytes\n",
			in->position, in->position - in->searchPosition);
		in->reported = 0;
	}
	return in->synced;
}

/* Process every complete packet. ended: there's no more input to wait for. */
static void process_buffer(struct input_s *in, int ended)
{
	while (in->synced || input_sync(in)) {
		int i = 0;
		for (; i + 188 <= in->length; i += 188) {
			uint8_t *pkt = in->buf + i;

			struct timeval ts;
			gettimeofday(&ts, NULL);
			if (in->held) {
				ts = in->heldTime;
				in->held = 0;
			}

			/* One bad sync byte is a corrupt packet. Two in a row, and we've lost the alignment. */
			if (!ltntstools_sync_present(pkt)) {
				if (i + 188 < in->length) {
					in->synced = ltntstools_sync_present(pkt + 188);
				} else if (!ended) {
					in->held = 1; /* Until the next one arrives */
					in->heldTime = ts;
				}
				if (!in->synced || in->held)
					break;
			}

			in->packetPosition = in->position + i;
			in->packetCount++;
			in->callback(in->userContext, pkt, in->packetPosition, ts);
		}
		input_consume(in, i);

		if (in->synced)
			break; /* Needs more input */
		in->searchPosition = in->position;
	}
}

int clock_inspector_read_input(AVIOContext *puc, int *running, int stopSeconds, uint64_t progressBytes,
	clock_inspector_packet_callback callback, void *userContext)
{
	struct input_s in = { .callback = callback, .userContext = userContext };
	const time_t stopTime = time(NULL) + stopSeconds;

	while (__atomic_load_n(running, __ATOMIC_RELAXED)) {

		if (stopSeconds && time(NULL) > stopTime) {
			__atomic_store_n(running, 0, __ATOMIC_RELAXED); /* After this buffer */
		}

		/* There's always space. Less than SYNC_BYTES are left by process_buffer(). */
		int rlen = avio_read(puc, in.buf + in.length, READ_BYTES);
		if (rlen == -EAGAIN) {
			usleep(1 * 1000);
			continue;
		}
		if (rlen < 0) {
			break;
		}
		in.length += rlen;

		process_buffer(&in, 0);

		if (progressBytes) {
			fprintf(stderr, "\rprocessing ... %.02f%%",
				((double)in.packetPosition / (double)progressBytes) * 100.0);
		}
	}
	process_buffer(&in, 1);

	if (in.reported) {
		printf("!SYNC No more transport packets, the search started at position %" PRIu64 "\n", in.searchPosition);
	}

	const int empty = in.position == 0 && in.length == 0;
	return in.packetCount == 0 && !empty ? -1 : 0;
}

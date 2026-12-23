/* Checks the PTS/DTS gap errors printed by the clock inspector. */
#include "tool_test.h"

#include "clock_inspector_pes.c"

int gRunning = 1;

/* Replacements for clock_inspector_ws.c, unused while ws_port is 0. */
void ws_notify_pts(struct tool_context_s *ctx, uint16_t pid, int64_t ticks90k,
	int64_t driftMs, double intervalMs, int haveScrDriftMs, double scrDriftMs, struct timeval ts) { }
void ws_notify_dts(struct tool_context_s *ctx, uint16_t pid, int64_t ticks90k,
	int64_t driftMs, double intervalMs, int haveScrDriftMs, double scrDriftMs, struct timeval ts) { }
void ws_notify_pid_seen(struct tool_context_s *ctx, uint16_t pid, const char *clockType) { }

#define PID 0x100

static void put_timestamp(uint8_t *p, int prefix, int64_t v)
{
	p[0] = (prefix << 4) | (((v >> 30) & 0x07) << 1) | 1;
	p[1] = v >> 22;
	p[2] = (((v >> 15) & 0x7f) << 1) | 1;
	p[3] = v >> 7;
	p[4] = ((v & 0x7f) << 1) | 1;
}

/* One transport packet, starting a video PES that has a PTS and a DTS. */
static void feed_pes(struct tool_context_s *ctx, int64_t pts, int64_t dts)
{
	uint8_t pkt[188];
	const uint8_t hdr[] = { 0x47, 0x40 | (PID >> 8), PID & 0xff, 0x10,
		0x00, 0x00, 0x01, 0xe0, 0x00, 0x00, 0x80, 0xc0, 10 };

	memset(pkt, 0xff, sizeof(pkt));
	memcpy(pkt, hdr, sizeof(hdr));
	put_timestamp(pkt + 13, 3, pts);
	put_timestamp(pkt + 18, 1, dts);

	struct timeval ts = { 1, 0 };
	processPESStats(ctx, pkt, 0, ts);
}

/* Feeds two PES's, with these gaps between their timestamps, and returns what they printed.
 * The PID carries the PCR too, which advances by the DTS gap.
 */
static const char *output_for_gaps(int ptsGapMs, int dtsGapMs)
{
	static char out[8192];
	struct tool_context_s *ctx = calloc(1, sizeof(*ctx));
	FILE *tmp = tmpfile();
	if (!ctx || !tmp) {
		fprintf(stderr, "FAIL: can't set up the test\n");
		exit(1);
	}

	for (int i = 0; i < MAX_PIDS; i++) {
		pthread_mutex_init(&ctx->pids[i].trend_pts.trendLock, NULL);
		pthread_mutex_init(&ctx->pids[i].trend_dts.trendLock, NULL);
		pthread_mutex_init(&ctx->pids[i].clockLock, NULL);
	}
	ctx->maxAllowablePTSDTSDrift = 700;
	ctx->scr_pid = PID;
	ctx->trendSize = 60;

	const int64_t pts = 10 * 90000, dts = 9 * 90000;
	fflush(stdout);
	int saved = dup(STDOUT_FILENO);
	dup2(fileno(tmp), STDOUT_FILENO);
	ctx->pids[PID].scr = dts * 300;
	feed_pes(ctx, pts, dts);
	ctx->pids[PID].scr += dtsGapMs * 27000LL;
	feed_pes(ctx, pts + ptsGapMs * 90, dts + dtsGapMs * 90);
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);

	rewind(tmp);
	out[fread(out, 1, sizeof(out) - 1, tmp)] = 0;
	fclose(tmp);

	trendReportFree(ctx);
	free(ctx);
	return out;
}

#define SCR_ERROR "frame measured in SCR ticks >= +-700ms "
#define GAP_ERROR " #000000002 Error. Difference between previous and current 90KHz clock >= +-700ms "

int main(void)
{
	/* Each error reports its own clock's gap. */
	const char *out = output_for_gaps(2000, 1000);
	CHECK(strstr(out, "!PTS" GAP_ERROR "(is 2000)") != NULL);
	CHECK(strstr(out, "!DTS" GAP_ERROR "(is 1000)") != NULL);
	CHECK(strstr(out, "!PTS #000000002 Error. Difference between previous and current PTS " SCR_ERROR "(is 1000)") != NULL);
	CHECK(strstr(out, "!DTS #000000002 Error. Difference between previous and current DTS " SCR_ERROR "(is 1000)") != NULL);

	/* The first timestamps have nothing to be compared with. */
	CHECK(strstr(out, "PTS #000000001 --") != NULL);
	CHECK(strstr(out, "DTS #000000001 --") != NULL);
	CHECK(strstr(out, "#000000001 Error") == NULL);

	/* Only the DTS jumps */
	out = output_for_gaps(40, 1000);
	CHECK(strstr(out, "!PTS" GAP_ERROR) == NULL);
	CHECK(strstr(out, "!DTS" GAP_ERROR "(is 1000)") != NULL);

	/* Neither does */
	out = output_for_gaps(40, 40);
	CHECK(strstr(out, "DTS #000000002") != NULL);
	CHECK(strstr(out, " Error. ") == NULL);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

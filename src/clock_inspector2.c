/* Copyright LiveTimeNet, Inc. 2026. All Rights Reserved. */

/* tstools_clock_inspector, with the measurements made by the clock analyzer in libltntstools.
 *
 * The output is intended to be identical to tstools_clock_inspector, so that they can be compared.
 * Everything here is either reading the input, or printing what the analyzer measured.
 *
 * There's one difference: the PTS and DTS "minus SCR" columns, and the error when a PTS is behind the
 * PCR, allow for the clocks wrapping at different times.
 *
 * The other exception is the conformance checks, that only this tool has. Every line about them starts with
 * !SPEC (a violation) or +SPEC (the totals, at the end). -Z removes them.
 *
 * Only this tool finds the transport packets in input that doesn't start with one, or that has bytes
 * missing or added. It reports that on lines that start with !SYNC.
 *
 * These parts are shared with tstools_clock_inspector. They only use the tool_context_s fields that
 * are set in this file:
 *  - processPacketStats(), pidReport()            clock_inspector_ts.c
 *  - ordered_clock_insert(), ordered_clock_dump() clock_inspector_pes.c
 *  - ws_*()                                       clock_inspector_ws.c
 *  - kernel_check_socket_sizes()                  clock_inspector_misc.c
 */
#include "clock_inspector_public.h"

/* Not in clock_inspector_public.h */
void ordered_clock_insert(struct xorg_list *list, struct ordered_clock_item_s *src);

#define DEFAULT_PCR_INTERVAL_MS 40

struct tool2_context_s
{
	struct tool_context_s *ctx; /* Options, and what the shared parts need */
	void *analyzer;
	uint64_t filepos;           /* Of the packet being processed */
	struct ltntstools_clock_analyzer_config_s cfg;
};

static int g_running = 1;

static void signal_handler(int signum)
{
	__atomic_store_n(&g_running, 0, __ATOMIC_RELAXED);
}

static void *notification_callback(struct tool_context_s *ctx, enum ltntstools_notification_event_e event,
	const struct ltntstools_stream_statistics_s *stats,
	const struct ltntstools_pid_statistics_s *pid)
{
	if (event == EVENT_UPDATE_PCR_MBPS) {
		double bps;
		ltntstools_bitrate_calculator_query_bitrate(ctx->libstats, &bps);
		printf("+TS PCR computed bitrate is %3.2f [ %f ]\n", bps / 1000000.0, bps);
	}
	return NULL;
}

static void usage(const char *progname)
{
	printf("A tool to extract PCR/SCR PTS/DTS clocks from all pids in a MPEGTS file, or stream.\n");
	printf("This is tstools_clock_inspector, using the libltntstools clock analyzer. The output is the same,\n");
	printf("with additional checks against ISO13818-1 and TR 101 290, on lines that start with !SPEC and +SPEC.\n");
	printf("It also skips anything in the input that isn't a transport packet, reported on lines that start with !SYNC.\n");
	printf("Usage:\n");
	printf("  -i <url> Eg: udp://227.1.20.45:4001?localaddr=192.168.20.45\n"
		"           192.168.20.45 is the IP addr where we'll issue a IGMP join\n");
	printf("  -T YYYYMMDDHHMMSS [def: current time]\n");
	printf("     Time is only relevant when running -s SCR mode. The tool will adjust\n");
	printf("     the initial SCR to match walltime, then any other SCR it reports will\n");
	printf("     be reported as initial walltime plus SCR difference. Useful when\n");
	printf("     trying to match TS files to other logging mechanisms based on datetime\n");
	printf("  -d Dump every ts packet header in hex to console (use additional -d for more detail)\n");
	printf("  -s Dump SCR/PCR time, adjusting for -T initial time if necessary\n");
	printf("  -S <0xpid> Use SCR on this pid. [def: 0x%04x]\n", DEFAULT_SCR_PID);
	printf("  -p Dump PTS/DTS (use additional -p to show PES header on console)\n");
	printf("  -D Max allowable PTS/DTS clock drift value in ms. [def: 700]\n");
	printf("  -I Max allowable PCR interval in ms, for the !SPEC check. DVB uses 40, ISO13818-1 allows 100. [def: %d]\n", DEFAULT_PCR_INTERVAL_MS);
	printf("  -R Reorder the PTS display output to be in ascending PTS order [def: disabled]\n");
	printf("     In this case we'll calculate the PTS intervals reliably based on picture frame display order [def: disabled]\n");
	printf("     This mode casuses all PES headers to be cached (growing memory usage over time), it's memory expensive.\n");
	printf("  -P Show progress indicator as a percentage when processing large files [def: disabled]\n");
	printf("  -Z Suppress any warnings relating to non-conformant stream timing issues [def: warnings are output]\n");
	printf("  -L Enable printing of PTS to SCR linear trend report [def: no]\n");
	printf("  -Y Enable printing of 'PES took x ms' walltime and tick delivery times within a stream [def: no]\n");
	printf("  -t <#seconds>. Stop after N seconds [def: 0 - unlimited]\n");
	printf("  -A <number> default trend size [def: %d]\n", DEFAULT_TREND_SIZE);
	printf("      108000 is 1hr of 30fps, 216000 is 1hr of 60fps, 5184000 is 24hrs of 60fps\n");
	printf("  -B <seconds> trend report output period [def: %d]\n", DEFAULT_TREND_REPORT_PERIOD);
	printf("  -W <port> Start a websocket (ws://) + HTML dashboard server on this TCP port,\n");
	printf("            streaming per-PID PCR/PTS/DTS walltime-drift in real time [def: disabled]\n");
	printf("            Browse to http://<host>:<port>/ once running.\n");

	printf("\n  Example UDP or RTP:\n");
	printf("    tstools_clock_inspector2 -i 'udp://227.1.20.80:4002?localaddr=192.168.20.45&buffer_size=2500000&overrun_nonfatal=1&fifo_size=50000000' -S 0x31 -p\n");
}


/* A time as text, without the newline. */
static const char *time_string(time_t t, char str[64])
{
	if (ctime_r(&t, str) == NULL)
		strcpy(str, "?\n");
	str[strcspn(str, "\n")] = 0;
	return str;
}

/* ---- Conformance ---- */

static void spec_pcr(struct tool2_context_s *t2, const struct ltntstools_clock_analyzer_event_s *event)
{
	const struct ltntstools_clock_analyzer_pcr_s *pcr = &event->pcr;
	if (!pcr->violations || !t2->ctx->enableNonTimingConformantMessages)
		return;

	char str[64];
	time_string(t2->ctx->current_stream_time, str);

	if (pcr->violations & LTNTSTOOLS_CLOCK_ANALYZER_SPEC_PCR_INTERVAL) {
		printf("!SPEC SCR #%09" PRIu64 " pid 0x%04x PCR interval is %.3f ms, the limit is %u ms @ %s\n",
			pcr->count, event->pid, (double)pcr->stepTicks / 27000.0, t2->cfg.maxPCRIntervalMs, str);
	}
	if (pcr->violations & LTNTSTOOLS_CLOCK_ANALYZER_SPEC_PCR_JUMP) {
		printf("!SPEC SCR #%09" PRIu64 " pid 0x%04x PCR jumped by %.3f ms without a discontinuity indicator @ %s\n",
			pcr->count, event->pid, (double)pcr->stepTicks / 27000.0, str);
	}
}

static void spec_pes(struct tool2_context_s *t2, const struct ltntstools_clock_analyzer_event_s *event)
{
	const struct ltntstools_clock_analyzer_timestamp_s *pts = &event->pes.pts, *dts = &event->pes.dts;
	if (!pts->present || !t2->ctx->enableNonTimingConformantMessages)
		return;

	char str[64];
	time_string(t2->ctx->current_stream_time, str);

	/* Without a DTS, the PTS is also the decode time. */
	const struct ltntstools_clock_analyzer_timestamp_s *decode = dts->present ? dts : pts;
	if (decode->violations & LTNTSTOOLS_CLOCK_ANALYZER_SPEC_DTS_ORDER) {
		printf("!SPEC %s #%09" PRIu64 " pid 0x%04x Decode time didn't increase, it changed by %.3f ms @ %s\n",
			dts->present ? "DTS" : "PTS", pts->count, event->pid, (double)decode->decodeStepTicks / 90.0, str);
	}
	if (pts->violations & LTNTSTOOLS_CLOCK_ANALYZER_SPEC_PTS_BEFORE_DTS) {
		printf("!SPEC PTS #%09" PRIu64 " pid 0x%04x PTS %" PRIi64 " is before the DTS %" PRIi64 " @ %s\n",
			pts->count, event->pid, pts->ticks, dts->ticks, str);
	}
	if (pts->violations & LTNTSTOOLS_CLOCK_ANALYZER_SPEC_PTS_INTERVAL) {
		printf("!SPEC PTS #%09" PRIu64 " pid 0x%04x PTS interval is %.3f ms, the limit is %u ms @ %s\n",
			pts->count, event->pid, (double)pts->stepTicks / 90.0, t2->cfg.maxPTSIntervalMs, str);
	}
}

static void spec_arrival(struct tool2_context_s *t2, const struct ltntstools_clock_analyzer_event_s *event)
{
	const struct ltntstools_clock_analyzer_arrival_s *a = &event->arrival;
	if (!a->violations || !t2->ctx->enableNonTimingConformantMessages)
		return;

	char str[64];
	printf("!SPEC PTS #%09" PRIu64 " pid 0x%04x PES finished arriving %s%.3f ms after its %s, a decoder would underflow @ %s\n",
		a->count, event->pid,
		a->approximate ? "at least " : "",
		(double)-a->marginTicks / 27000.0,
		a->hasDTS ? "DTS" : "PTS",
		time_string(t2->ctx->current_stream_time, str));
}

static void spec_totals_print(struct tool2_context_s *t2)
{
	for (int i = 0; i < MAX_PIDS; i++) {
		struct ltntstools_clock_analyzer_pid_s r;
		if (ltntstools_clock_analyzer_query_pid(t2->analyzer, i, &r) < 0)
			continue;

		if (r.pcr.count) {
			printf("+SPEC pid: 0x%04x PCRs: %" PRIu64 " errors: interval %" PRIu64 ", jump %" PRIu64 " (signalled clock changes: %" PRIu64 ")\n",
				i, r.pcr.count, r.pcrIntervalCount, r.pcrJumpCount, r.discontinuityCount);
		}
		if (r.pts.count) {
			printf("+SPEC pid: 0x%04x PTSs: %" PRIu64 " errors: decode order %" PRIu64 ", PTS before DTS %" PRIu64 ", PTS interval %" PRIu64 "\n",
				i, r.pts.count, r.dtsOrderCount, r.ptsBeforeDTSCount, r.ptsIntervalCount);
		}
		if (r.arrivalCount) {
			printf("+SPEC pid: 0x%04x Video PES arrivals: %" PRIu64 " errors: late %" PRIu64 " (lowest margin before decode: %.3f ms)\n",
				i, r.arrivalCount, r.pesLateCount, (double)r.arrivalMarginMinTicks / 27000.0);
		}
	}
}

/* ---- PCR ---- */

static void process_pcr(struct tool2_context_s *t2, const struct ltntstools_clock_analyzer_event_s *event)
{
	struct tool_context_s *ctx = t2->ctx;
	const struct ltntstools_clock_analyzer_pcr_s *pcr = &event->pcr;
	const uint16_t pid = event->pid;

	int64_t stc;
	if (ltntstools_bitrate_calculator_query_stc(ctx->libstats, &stc) == 0 && ctx->verbose) {
		printf("+STC %" PRIi64 " is %10s pcr by %14" PRIi64 " ticks (developer debug - ignore)\n",
			stc,
			stc > pcr->ticks ? "ahead of" : "behind the",
			ltntstools_scr_diff(stc, pcr->ticks));
	}

	/* The websocket thread reads this */
	pthread_mutex_lock(&ctx->pids[pid].clockLock);
	ctx->pids[pid].scr_updateCount = pcr->count;
	pthread_mutex_unlock(&ctx->pids[pid].clockLock);

	if (ctx->ws_port > 0 && pid == ctx->scr_pid && pcr->count == 1) {
		ws_notify_pid_seen(ctx, pid, "pcr");
	}

	if (ctx->scr_linenr++ == 0) {
		printf("+SCR Timing           filepos ------------>                   SCR  <--- SCR-DIFF ------>  SCR             Walltime ----------------------------->  Drift\n");
		printf("+SCR Timing               Hex           Dec   PID       27MHz VAL       TICKS         uS  Timecode        Now                      secs               ms\n");
	}
	if (ctx->scr_linenr > 24)
		ctx->scr_linenr = 0;

	ctx->current_stream_time = ctx->initial_time + (ltntstools_scr_diff(pcr->firstTicks, pcr->ticks) / 27000000);

	/* Drift is only displayed for the pid given by -S. It's zero until it has been measured. */
	const int haveDrift = ltntstools_pid_stats_pid_get_contains_pcr(ctx->libstats, pid);
	const int64_t driftMs = pcr->driftValid ? pcr->driftUs / 1000 : 0;
	char drift[32];
	if (haveDrift) {
		snprintf(drift, sizeof(drift), "%5" PRIi64, driftMs);
	} else {
		snprintf(drift, sizeof(drift), "    NA");
	}

	/* A PCR that goes backwards has a negative interval, which is sent as null. */
	if (ctx->ws_port > 0 && pid == ctx->scr_pid && haveDrift) {
		ws_notify_pcr(ctx, pid, pcr->ticks, driftMs, pcr->count == 1 ? -1.0 : (double)pcr->diffTicks / 27000.0, event->ts);
	}

	char *ascii = NULL;
	ltntstools_pcr_to_ascii(&ascii, pcr->ticks);

	char now[64];
	printf("SCR #%09" PRIu64 " -- %011" PRIx64 " %13" PRIu64 "  %04x  %14" PRIu64 "  %10" PRIu64 "  %9" PRIu64 "  %s  %s %08d.%03d %6s\n",
		pcr->count,
		t2->filepos,
		t2->filepos,
		pid,
		(uint64_t)pcr->ticks,
		(uint64_t)pcr->diffTicks,
		(uint64_t)pcr->diffTicks / 27,
		ascii ? ascii : "",
		time_string(time(NULL), now),
		(int)event->ts.tv_sec,
		(int)event->ts.tv_usec / 1000,
		drift);

	free(ascii);
}

/* ---- PTS and DTS ---- */

static void print_gap_errors(struct tool_context_s *ctx, const char *name, const struct ltntstools_clock_analyzer_timestamp_s *t)
{
	if ((t->violations & (LTNTSTOOLS_CLOCK_ANALYZER_GAP | LTNTSTOOLS_CLOCK_ANALYZER_GAP_PCR)) == 0)
		return;

	char str[64];
	time_string(ctx->current_stream_time, str);

	if (t->violations & LTNTSTOOLS_CLOCK_ANALYZER_GAP) {
		printf("!%s #%09" PRIi64 " Error. Difference between previous and current 90KHz clock >= +-%" PRIi64 "ms (is %" PRIi64 ") @ %s\n",
			name,
			t->count,
			ctx->maxAllowablePTSDTSDrift,
			PTS_TICKS_TO_MS(t->diffTicks),
			str);
	}
	if (t->violations & LTNTSTOOLS_CLOCK_ANALYZER_GAP_PCR) {
		printf("!%s #%09" PRIi64 " Error. Difference between previous and current %s frame measured in SCR ticks >= +-%" PRIi64 "ms (is %" PRIi64 ") @ %s\n",
			name,
			t->count,
			name,
			ctx->maxAllowablePTSDTSDrift,
			t->pcrElapsedMs,
			str);
	}
}

/* lineNr is the number of the PTS, for both: a DTS always arrives with a PTS. */
static void print_timestamp(struct tool2_context_s *t2, const char *name, uint64_t lineNr,
	const struct ltntstools_clock_analyzer_event_s *event, const struct ltntstools_clock_analyzer_timestamp_s *t)
{
	char now[64];
	printf("%s #%09" PRIi64
		" -- %011" PRIx64
		" %13" PRIu64
		"  %04x  "
		"%14" PRIi64
		"  %10" PRIi64
		" %10.2f %9" PRIi64
		" %10" PRIi64
		" %9.2f  %s %08d.%03d %6" PRIi64 "\n",
		name,
		lineNr,
		t2->filepos,
		t2->filepos,
		event->pid,
		t->ticks,
		t->diffTicks,
		(double)t->diffTicks / 90,
		t->pcrElapsedMs,
		t->minusPCRTicks,
		(double)t->minusPCRTicks / 27000.0,
		time_string(time(NULL), now),
		(int)event->ts.tv_sec,
		(int)event->ts.tv_usec / 1000,
		t->driftUs / 1000);
}

/* Tell the websocket thread, and its clients, about a clock the first time it's measured. */
static void clock_seen(struct tool_context_s *ctx, uint16_t pid, int *initialized, const char *type)
{
	pthread_mutex_lock(&ctx->pids[pid].clockLock);
	int first = !*initialized;
	*initialized = 1;
	pthread_mutex_unlock(&ctx->pids[pid].clockLock);

	if (first && ctx->ws_port > 0)
		ws_notify_pid_seen(ctx, pid, type);
}

static void process_pes(struct tool2_context_s *t2, const struct ltntstools_clock_analyzer_event_s *event)
{
	struct tool_context_s *ctx = t2->ctx;
	const struct ltntstools_clock_analyzer_pes_s *pes = &event->pes;
	const struct ltntstools_clock_analyzer_timestamp_s *pts = &pes->pts, *dts = &pes->dts;
	struct pid_s *p = &ctx->pids[event->pid];

	/* A clock is announced by the PES after the first one that has it, when it can be measured. */
	if (p->pes.PTS_DTS_flags & 2)
		clock_seen(ctx, event->pid, &p->clk_pts_initialized, "pts");
	if (p->pes.PTS_DTS_flags == 3)
		clock_seen(ctx, event->pid, &p->clk_dts_initialized, "dts");
	p->pes.PTS_DTS_flags = pes->packet->PTS_DTS_flags;

	if (ctx->pts_linenr++ == 0) {
		printf("+PTS/DTS Timing       filepos ------------>               PTS/DTS  <------- DIFF ------> <---- SCR <--PTS*300--------->  Walltime ----------------------------->  Drift\n");
		printf("+PTS/DTS Timing           Hex           Dec   PID       90KHz VAL       TICKS         MS   Diff MS  minus SCR        ms  Now                      secs               ms\n");
	}
	if (ctx->pts_linenr > 24)
		ctx->pts_linenr = 0;

	if (pts->present) {
		p->pts_count = pts->count;

		if (ctx->ws_port > 0 && pts->driftValid) {
			ws_notify_pts(ctx, event->pid, pts->ticks, pts->driftUs / 1000,
				pts->havePrevious ? (double)pts->diffTicks / 90.0 : -1.0,
				pts->havePCR, (double)pts->minusPCRTicks / 27000.0, event->ts);
		}

		if ((pts->violations & LTNTSTOOLS_CLOCK_ANALYZER_LATE) && ctx->enableNonTimingConformantMessages) {
			char str[64];
			printf("!PTS #%09" PRIi64 " Error. The PTS is arriving BEHIND the PCR, the PTS is late. The stream is not timing conformant @ %s\n",
				pts->count,
				time_string(ctx->current_stream_time, str));
		}
		print_gap_errors(ctx, "PTS", pts);

		if (ctx->order_asc_pts_output) {
			if (pts->count == 1) {
				xorg_list_init(&p->ordered_pts_list);
			}

			struct ordered_clock_item_s item;
			memset(&item, 0, sizeof(item));
			item.nr = pts->count;
			item.clock = pts->ticks;
			item.filepos = t2->filepos;
			ordered_clock_insert(&p->ordered_pts_list, &item);
		} else {
			print_timestamp(t2, "PTS", pts->count, event, pts);

			if (ctx->enablePESDeliveryReport) {
				printf("!PTS #%09" PRIi64 "                              %04x took %10" PRIi64 " SCR ticks to arrive, or %9.03f ms, %9" PRIi64 " uS walltime %s\n",
					pts->count - 1,
					event->pid,
					pes->deliveryTicks,
					(double)pes->deliveryTicks / 27000.0,
					pes->deliveryUs,
					pes->deliveryTicks == 0 ? "(probably delivered in a single SCR interval period, so basically no ticks measured)" : "");
			}
		}
	}

	if (dts->present) {
		if (ctx->ws_port > 0 && dts->driftValid) {
			ws_notify_dts(ctx, event->pid, dts->ticks, dts->driftUs / 1000,
				dts->havePrevious ? (double)dts->diffTicks / 90.0 : -1.0,
				dts->havePCR, (double)dts->minusPCRTicks / 27000.0, event->ts);
		}
		print_gap_errors(ctx, "DTS", dts);
		print_timestamp(t2, "DTS", pts->count, event, dts);
	}

	if (pes->parsed && ctx->doPESStatistics > 1) {
		ltn_pes_packet_dump((struct ltn_pes_packet_s *)pes->packet, "    ");
	}
}

static void analyzer_callback(void *userContext, const struct ltntstools_clock_analyzer_event_s *event)
{
	struct tool2_context_s *t2 = userContext;

	if (event->type == LTNTSTOOLS_CLOCK_ANALYZER_EVENT_PCR) {
		process_pcr(t2, event);
		spec_pcr(t2, event);
	} else
	if (event->type == LTNTSTOOLS_CLOCK_ANALYZER_EVENT_PES) {
		process_pes(t2, event);
		spec_pes(t2, event);
	} else
	if (event->type == LTNTSTOOLS_CLOCK_ANALYZER_EVENT_ARRIVAL) {
		spec_arrival(t2, event);
	}
}

/* ---- Trends ---- */

static void trend_print(struct tool2_context_s *t2, uint16_t pid, enum ltntstools_clock_analyzer_clock_e clock)
{
	/* This is a copy, the analyzer can continue to add to its own. */
	struct ltntstools_lineartrend_s *trend;
	if (ltntstools_clock_analyzer_query_trend(t2->analyzer, pid, clock, &trend) < 0)
		return;

	if (t2->ctx->enableTrendReport >= 2) {
		ltntstools_lineartrend_save_csv(trend, trend->name);
	}
	if (t2->ctx->enableTrendReport >= 3) {
		ltntstools_lineartrend_printf(trend);
	}

	double slope, intercept, deviation, r2;
	ltntstools_lineartrend_calculate(trend, &slope, &intercept, &deviation);
	ltntstools_lineartrend_calculate_r_squared(trend, slope, intercept, &r2);

	char now[64];
	printf("PID 0x%04x - Trend '%s', %8d entries, Slope %18.8f, Deviation is %12.2f, r2 is %12.8f @ %s\n",
		pid,
		trend->name,
		trend->count,
		slope, deviation, r2,
		time_string(time(NULL), now));

	ltntstools_lineartrend_free(trend);
}

static void trends_print(struct tool2_context_s *t2)
{
	for (int i = 0; i < MAX_PIDS; i++) {
		trend_print(t2, i, LTNTSTOOLS_CLOCK_ANALYZER_PTS);
		trend_print(t2, i, LTNTSTOOLS_CLOCK_ANALYZER_DTS);
	}
}

static void *trend_thread(void *arg)
{
	struct tool2_context_s *t2 = arg;

	time_t next = time(NULL) + t2->ctx->reportPeriod;
	while (__atomic_load_n(&g_running, __ATOMIC_RELAXED)) {
		usleep(250 * 1000);
		if (time(NULL) < next)
			continue;

		printf("Dumping trend report(s)\n");
		trends_print(t2);
		next = time(NULL) + t2->ctx->reportPeriod;
	}
	return NULL;
}

/* ---- Input ---- */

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

static void process_packet(struct tool2_context_s *t2, uint8_t *pkt, uint64_t filepos, struct timeval ts)
{
	struct tool_context_s *ctx = t2->ctx;

	t2->filepos = filepos;

	/* For the bitrate and STC. */
	ltntstools_pid_stats_update(ctx->libstats, pkt, 1);

	processPacketStats(ctx, pkt, t2->filepos, ts);

	if (ctx->doSCRStatistics) {
		if (ltntstools_clock_analyzer_write(t2->analyzer, pkt, 1, &ts) < 0) {
			fprintf(stderr, "Unable to analyze the packet at %" PRIu64 ", out of memory\n", t2->filepos);
		}
	}

	ctx->ts_total_packets++;
}

/* Process every complete packet. ended: there's no more input to wait for. */
static void process_buffer(struct tool2_context_s *t2, struct input_s *in, int ended)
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

			process_packet(t2, pkt, in->position + i, ts);
		}
		input_consume(in, i);

		if (in->synced)
			break; /* Needs more input */
		in->searchPosition = in->position;
	}
}

/* Returns when the input ends, or the user stops the tool. 0 on success, or -1 if the input
 * doesn't contain any transport packets.
 */
static int process_input(struct tool2_context_s *t2, AVIOContext *puc, int progressReport, uint64_t fileLengthBytes, int stopSeconds)
{
	struct input_s in = { 0 };
	const time_t stopTime = time(NULL) + stopSeconds;

	while (__atomic_load_n(&g_running, __ATOMIC_RELAXED)) {

		if (stopSeconds && time(NULL) > stopTime) {
			signal_handler(SIGINT); /* After this buffer */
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

		process_buffer(t2, &in, 0);

		if (progressReport) {
			fprintf(stderr, "\rprocessing ... %.02f%%",
				((double)t2->filepos / (double)fileLengthBytes) * 100.0);
		}
	}
	process_buffer(t2, &in, 1);

	if (in.reported) {
		printf("!SYNC No more transport packets, the search started at position %" PRIu64 "\n", in.searchPosition);
	}

	const int empty = in.position == 0 && in.length == 0;
	return t2->ctx->ts_total_packets == 0 && !empty ? -1 : 0;
}

static void ordered_clocks_print(struct tool_context_s *ctx)
{
	for (int i = 0; i < MAX_PIDS; i++) {
		if (ctx->pids[i].pts_count == 0)
			continue;

		ordered_clock_dump(&ctx->pids[i].ordered_pts_list, i);

		struct ordered_clock_item_s *item, *next;
		xorg_list_for_each_entry_safe(item, next, &ctx->pids[i].ordered_pts_list, list) {
			xorg_list_del(&item->list);
			free(item);
		}
	}
}

int clock_inspector2(int argc, char *argv[])
{
	int ch;
	int progressReport = 0;
	int stopSeconds = 0;
	int maxPCRIntervalMs = DEFAULT_PCR_INTERVAL_MS;
	int ret = 1;

	struct tool2_context_s tool = { 0 }, *t2 = &tool;
	struct tool_context_s *ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		fprintf(stderr, "Unable to allocate the tool context\n");
		return 1;
	}
	t2->ctx = ctx;

	for (int i = 0; i < MAX_PIDS; i++) {
		pthread_mutex_init(&ctx->pids[i].clockLock, NULL);
	}
	ctx->maxAllowablePTSDTSDrift = 700;
	ctx->scr_pid = DEFAULT_SCR_PID;
	ctx->enableNonTimingConformantMessages = 1;
	ctx->trendSize = DEFAULT_TREND_SIZE;
	ctx->reportPeriod = DEFAULT_TREND_REPORT_PERIOD;

	if (ltntstools_pid_stats_alloc(&ctx->libstats) < 0) {
		fprintf(stderr, "Unable to allocate the stream statistics\n");
		free(ctx);
		return 1;
	}

	while ((ch = getopt(argc, argv, "?dhi:spt:vA:B:T:D:I:LPRS:YZW:")) != -1) {
		switch (ch) {
		case 'A':
			ctx->trendSize = atoi(optarg);
			if (ctx->trendSize < 60) {
				ctx->trendSize = 60;
			}
			break;
		case 'B':
			ctx->reportPeriod = atoi(optarg);
			if (ctx->reportPeriod < 5) {
				ctx->reportPeriod = 5;
			}
			break;
		case 'd':
			ctx->dumpHex++;
			break;
		case 'i':
			ctx->iname = optarg;
			break;
		case 'p':
			ctx->doSCRStatistics = 1; /* PTS and DTS are compared with the SCR */
			ctx->doPESStatistics++;
			break;
		case 'L':
			ctx->enableTrendReport++;
			break;
		case 'P':
			progressReport = 1;
			break;
		case 's':
			ctx->doSCRStatistics = 1;
			break;
		case 'S':
		{
			unsigned int pid;
			if (sscanf(optarg, "0x%x", &pid) != 1 || pid >= MAX_PIDS) {
				usage(argv[0]);
				exit(1);
			}
			ctx->scr_pid = pid;
			ltntstools_pid_stats_pid_set_contains_pcr(ctx->libstats, ctx->scr_pid);
			ltntstools_notification_register_callback(ctx->libstats, EVENT_UPDATE_PCR_MBPS, ctx,
				(ltntstools_notification_callback)notification_callback);
			break;
		}
		case 'D':
			ctx->maxAllowablePTSDTSDrift = atoi(optarg);
			break;
		case 'I':
			maxPCRIntervalMs = atoi(optarg);
			if (maxPCRIntervalMs <= 0) {
				usage(argv[0]);
				fprintf(stderr, "-I invalid interval\n");
				exit(1);
			}
			break;
		case 'R':
			ctx->order_asc_pts_output = 1;
			break;
		case 'T':
		{
			struct tm tm = { 0 };
			if (sscanf(optarg, "%04d%02d%02d%02d%02d%02d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
				&tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6)
			{
				usage(argv[0]);
				fprintf(stderr, "-T invalid datetime\n");
				exit(1);
			}
			tm.tm_year -= 1900;
			tm.tm_mon -= 1;
			ctx->initial_time = mktime(&tm);
			break;
		}
		case 'Y':
			ctx->enablePESDeliveryReport = 1;
			break;
		case 't':
			stopSeconds = atoi(optarg);
			break;
		case 'v':
			ctx->verbose++;
			break;
		case 'Z':
			ctx->enableNonTimingConformantMessages = 0;
			break;
		case 'W':
			ctx->ws_port = atoi(optarg);
			if (ctx->ws_port <= 0 || ctx->ws_port > 65535) {
				usage(argv[0]);
				fprintf(stderr, "-W invalid port\n");
				exit(1);
			}
			break;
		default:
			usage(argv[0]);
			exit(1);
		}
	}

	if (ctx->initial_time == 0) {
		time(&ctx->initial_time);
	}

	if (ctx->iname == 0) {
		usage(argv[0]);
		fprintf(stderr, "\nError, -i is mandatory, aborting\n\n");
		exit(1);
	}

	ltntstools_clock_analyzer_config_init(&t2->cfg);
	t2->cfg.pcrPID = ctx->scr_pid;
	t2->cfg.pcrOnly = ctx->doPESStatistics == 0;
	t2->cfg.maxGapMs = ctx->maxAllowablePTSDTSDrift;
	t2->cfg.maxPCRIntervalMs = maxPCRIntervalMs;
	t2->cfg.trendSize = ctx->enableTrendReport ? ctx->trendSize : 0;
	t2->cfg.callback = analyzer_callback;
	t2->cfg.userContext = t2;
	int err = ltntstools_clock_analyzer_alloc(&t2->analyzer, &t2->cfg);
	if (err < 0) {
		fprintf(stderr, "Unable to allocate the clock analyzer, error %d\n", err);
		goto no_analyzer;
	}

	uint64_t fileLengthBytes = 0;
	FILE *fh = fopen(ctx->iname, "rb");
	if (fh) {
		fseeko(fh, 0, SEEK_END);
		fileLengthBytes = ftello(fh);
		fclose(fh);
	} else {
		progressReport = 0;
	}

	int wsRunning = 0;
	if (ctx->ws_port > 0) {
		if (ws_initialize(ctx) == 0) {
			if (pthread_create(&ctx->ws_threadId, NULL, ws_thread_func, ctx) == 0) {
				wsRunning = 1;
				printf("Websocket PCR feed + dashboard listening on http://localhost:%d/\n", ctx->ws_port);
			} else {
				ws_free(ctx);
			}
		}
		if (!wsRunning) {
			fprintf(stderr, "-W: unable to start websocket server on port %d\n", ctx->ws_port);
			ctx->ws_port = 0;
		}
	}

	avformat_network_init();
	AVIOContext *puc;
	if (avio_open2(&puc, ctx->iname, AVIO_FLAG_READ | AVIO_FLAG_NONBLOCK | AVIO_FLAG_DIRECT, NULL, NULL) < 0) {
		fprintf(stderr, "-i error, unable to open file or url\n");
		goto no_input;
	}

	kernel_check_socket_sizes(puc);

	pthread_t trendThreadId;
	int trendRunning = 0;
	if (ctx->enableTrendReport) {
		printf("Enabled Linear Trend reporting for PTS to SCR deltas\n");
		trendRunning = pthread_create(&trendThreadId, NULL, trend_thread, t2) == 0;
		if (!trendRunning)
			fprintf(stderr, "Unable to start the trend report thread, trends are only reported at the end\n");
	}

	signal(SIGINT, signal_handler);

	const int noPackets = process_input(t2, puc, progressReport, fileLengthBytes, stopSeconds) < 0;
	avio_close(puc);

	__atomic_store_n(&g_running, 0, __ATOMIC_RELAXED);
	if (trendRunning) {
		pthread_join(trendThreadId, NULL);
	}

	if (progressReport) {
		fprintf(stderr, "\ndone\n");
	}

	if (noPackets) {
		fprintf(stderr, "-i error, the input doesn't contain any transport packets\n");
		goto no_input;
	}

	printf("\n");
	pidReport(ctx);
	if (ctx->enableNonTimingConformantMessages) {
		spec_totals_print(t2);
	}
	if (ctx->enableTrendReport) {
		trends_print(t2);
	}
	if (ctx->order_asc_pts_output) {
		ordered_clocks_print(ctx);
	}
	ret = 0;

no_input:
	if (wsRunning) {
		__atomic_store_n(&ctx->ws_threadTerminate, 1, __ATOMIC_RELAXED);
		ws_interrupt(ctx);
		pthread_join(ctx->ws_threadId, NULL);
		ws_free(ctx);
	}
	ltntstools_clock_analyzer_free(t2->analyzer);

no_analyzer:
	ltntstools_notification_unregister_callbacks(ctx->libstats);
	ltntstools_pid_stats_free(ctx->libstats);
	for (int i = 0; i < MAX_PIDS; i++) {
		pthread_mutex_destroy(&ctx->pids[i].clockLock);
	}
	free(ctx);
	return ret;
}

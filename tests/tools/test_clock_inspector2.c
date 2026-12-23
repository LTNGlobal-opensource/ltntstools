/* Checks that tstools_clock_inspector2 has exactly the same output as tstools_clock_inspector.
 *
 * Both complete tools are run on the same generated streams. The tools, and the parts of
 * libltntstools that measure time, are compiled into this test with a simulated clock and input
 * (see CMakeLists.txt), so every column has to match, including walltime, drift and trends.
 *
 * There's one intended difference in the output. tstools_clock_inspector doesn't allow for the PTS
 * and PCR wrapping at different times, in the "minus SCR" columns and the BEHIND the PCR error. Its
 * output is corrected here, see correct_wraps(), and then has to match exactly.
 *
 * Only tstools_clock_inspector2 finds the packets in input that isn't aligned, see check_sync().
 *
 * Only tstools_clock_inspector2 has the conformance checks. Their lines, !SPEC and +SPEC, are moved
 * to spec.txt before comparing, and are checked separately.
 */
#include "tool_test.h"

#include <dirent.h>
#include <math.h>
#include <sys/stat.h>

#include "clock_inspector_public.h"

int clock_inspector(int argc, char *argv[]);
int clock_inspector2(int argc, char *argv[]);

/* ---- Simulated clock: only reading the input moves it ---- */

static int64_t clockUs;

int fake_gettimeofday(struct timeval *tv, void *tz)
{
	int64_t us = __atomic_load_n(&clockUs, __ATOMIC_RELAXED);
	tv->tv_sec = us / 1000000;
	tv->tv_usec = us % 1000000;
	return 0;
}

time_t fake_time(time_t *t)
{
	time_t now = __atomic_load_n(&clockUs, __ATOMIC_RELAXED) / 1000000;
	if (t)
		*t = now;
	return now;
}

/* ---- The generated stream, in reads of up to 7 packets ---- */

struct read_s
{
	int64_t us;
	int bytes;
	uint8_t data[7 * 188];
};

#define MAX_READS 20000
static struct read_s *reads;
static int readCount, readNext;

int fake_avio_open2(AVIOContext **s, const char *url, int flags, const AVIOInterruptCB *int_cb, AVDictionary **options)
{
	static int handle;
	*s = (AVIOContext *)&handle;
	readNext = 0;
	return 0;
}

int fake_avio_read(AVIOContext *s, unsigned char *buf, int size)
{
	if (readNext >= readCount) {
		/* With -L, tstools_clock_inspector waits for the user to stop it at the end of a file. */
		__atomic_store_n(&gRunning, 0, __ATOMIC_RELAXED);
		return -1;
	}

	struct read_s *r = &reads[readNext++];
	__atomic_store_n(&clockUs, r->us, __ATOMIC_RELAXED);
	memcpy(buf, r->data, r->bytes);
	return r->bytes;
}

int fake_avio_close(AVIOContext *s) { return 0; }

/* ---- Replacements for clock_inspector_ws.c and clock_inspector_misc.c ---- */

static FILE *wsLog;
static int correctWraps; /* Boolean, running tstools_clock_inspector */

/* The PTS or DTS minus the PCR, in 27MHz ticks, allowing for only one of them having wrapped. */
static int64_t correct_wrap(int64_t ticks)
{
	const int64_t wrap = (1LL << 33) * 300;
	if (ticks > wrap / 2)
		return ticks - wrap;
	if (ticks < -(wrap / 2))
		return ticks + wrap;
	return ticks;
}

int ws_initialize(struct tool_context_s *ctx) { return 0; }
void ws_interrupt(struct tool_context_s *ctx) { }
void ws_free(struct tool_context_s *ctx) { }
void *ws_thread_func(void *tool_context) { return NULL; }

static void log_clock(const char *type, uint16_t pid, int64_t ticks, int64_t driftMs, double intervalMs, int have, double scrDriftMs, struct timeval ts)
{
	if (correctWraps && have)
		scrDriftMs = (double)correct_wrap(llround(scrDriftMs * 27000.0)) / 27000.0;
	fprintf(wsLog, "%s %04x %" PRIi64 " %" PRIi64 " %f %d %f %d.%06d\n", type, pid, ticks, driftMs, intervalMs,
		have, scrDriftMs, (int)ts.tv_sec, (int)ts.tv_usec);
}
void ws_notify_pcr(struct tool_context_s *ctx, uint16_t pid, uint64_t ticks27MHz, int64_t driftMs, double intervalMs, struct timeval ts)
{
	/* The one intended difference: when the PCR goes backwards, tstools_clock_inspector sends an
	 * interval of 2^64 ticks. It should be negative, which means that there isn't one.
	 */
	if (intervalMs > 1e14)
		intervalMs -= 18446744073709551616.0 / 27000.0;
	if (intervalMs < 0)
		intervalMs = -1;
	log_clock("pcr", pid, ticks27MHz, driftMs, intervalMs, 0, 0, ts);
}
void ws_notify_pts(struct tool_context_s *ctx, uint16_t pid, int64_t ticks90k, int64_t driftMs, double intervalMs, int have, double scrDriftMs, struct timeval ts)
{
	log_clock("pts", pid, ticks90k, driftMs, intervalMs, have, scrDriftMs, ts);
}
void ws_notify_dts(struct tool_context_s *ctx, uint16_t pid, int64_t ticks90k, int64_t driftMs, double intervalMs, int have, double scrDriftMs, struct timeval ts)
{
	log_clock("dts", pid, ticks90k, driftMs, intervalMs, have, scrDriftMs, ts);
}
void ws_notify_pid_seen(struct tool_context_s *ctx, uint16_t pid, const char *clockType)
{
	fprintf(wsLog, "seen %04x %s\n", pid, clockType);
}

void kernel_check_socket_sizes(AVIOContext *i) { }
int validateClockMath() { return 0; }
int validateLinearTrend() { return 0; }
int validateClockLocking() { return 0; }
int validateLinearTrendDataset() { return 0; }
int validateLinearTrendSafety() { return 0; }

/* ---- Stream generator ---- */

#define PCR_PID   0x31
#define VIDEO_PID 0x100
#define AUDIO_PID 0x101
#define NONE      INT64_MIN
#define MS        90LL               /* In 90KHz ticks */
#define PTS_WRAP  (1LL << 33)

static uint32_t seed;
static uint8_t cc[8192];

static uint32_t rnd(uint32_t n)
{
	seed = seed * 1103515245 + 12345;
	return ((seed >> 16) ^ (seed << 5)) % n;
}

static void add_packet(const uint8_t *pkt, int64_t us)
{
	struct read_s *r = readCount ? &reads[readCount - 1] : NULL;
	if (!r || r->us != us || r->bytes == sizeof(r->data)) {
		if (readCount == MAX_READS) {
			fprintf(stderr, "FAIL: the stream is too long\n");
			exit(1);
		}
		r = &reads[readCount++];
		r->us = us;
		r->bytes = 0;
	}
	memcpy(r->data + r->bytes, pkt, 188);
	r->bytes += 188;
}

static void put_timestamp(uint8_t *p, int prefix, int64_t v)
{
	p[0] = (prefix << 4) | (((v >> 30) & 0x07) << 1) | 1;
	p[1] = v >> 22;
	p[2] = (((v >> 15) & 0x7f) << 1) | 1;
	p[3] = v >> 7;
	p[4] = ((v & 0x7f) << 1) | 1;
}

static int signalDiscontinuity; /* Boolean, on the next packet with a PCR */

/* Any packet. pusi: start a PES. Each clock can be NONE. pcr is in 90KHz ticks. */
static void packet(int64_t us, uint16_t pid, int pusi, int64_t pts, int64_t dts, int64_t pcr)
{
	uint8_t pkt[188];
	memset(pkt, 0xff, sizeof(pkt));
	pkt[0] = 0x47;
	pkt[1] = (pusi ? 0x40 : 0) | (pid >> 8);
	pkt[2] = pid;
	pkt[3] = 0x10 | (cc[pid]++ & 0x0f);

	uint8_t *p = pkt + 4;
	if (pcr != NONE) {
		pkt[3] |= 0x20;
		p[0] = 7;
		p[1] = 0x10 | (signalDiscontinuity ? 0x80 : 0);
		signalDiscontinuity = 0;
		ltntstools_pcr_packTo(p + 2, 6, (pcr & (PTS_WRAP - 1)) * 300 + rnd(300));
		p += 8;
	}
	if (pusi) {
		const uint8_t hdr[] = { 0, 0, 1, pid == AUDIO_PID ? 0xc0 : 0xe0, 0, 0, 0x80 };
		memcpy(p, hdr, sizeof(hdr));
		p[7] = pts == NONE ? 0 : dts == NONE ? 0x80 : 0xc0;
		p[8] = pts == NONE ? 0 : dts == NONE ? 5 : 10;
		if (pts != NONE)
			put_timestamp(p + 9, dts == NONE ? 2 : 3, pts & (PTS_WRAP - 1));
		if (dts != NONE)
			put_timestamp(p + 14, 1, dts & (PTS_WRAP - 1));
	}
	add_packet(pkt, us);
}

enum { CLEAN = 0, SHARED_PCR = 1, ERRORS = 2, GARBAGE = 4 };

/* 25fps video with B frames, and audio, starting from this clock value. */
static void generate(int64_t start, int frames, int flags)
{
	const uint16_t pcrPID = flags & SHARED_PCR ? VIDEO_PID : PCR_PID;
	int64_t clock = start, us = 1700000000123456LL;

	seed = 1 + flags;
	memset(cc, 0, sizeof(cc));
	readCount = 0;

	for (int f = 0; f < frames; f++) {
		clock += 40 * MS;
		us += 40000 + 13;                        /* Drifts */
		int64_t t = us + rnd(9000);              /* Jitters */
		int64_t dts = clock + 200 * MS;
		int64_t pts = dts + (f % 3 == 0 ? 120 : f % 3 == 1 ? 0 : 40) * MS;

		if (flags & ERRORS) {
			switch (rnd(12)) {
			case 0: clock += rnd(3000) * MS; break;             /* A gap */
			case 1: clock -= rnd(3000) * MS; break;             /* Backwards */
			case 2: pts -= rnd(1000) * MS; break;               /* Late */
			case 3: cc[VIDEO_PID] += rnd(3); break;             /* Lost packets */
			case 4: pts = dts = NONE; break;
			case 5: us += rnd(2000000); break;                  /* Stalled */
			case 6: if (rnd(4) == 0) clock = rnd(1 << 30); break; /* Restarted */
			}
		}
		if (pts == dts)
			dts = NONE; /* B frames only have a PTS */

		if (!(flags & SHARED_PCR)) {
			packet(t, PCR_PID, 0, NONE, NONE, clock);
			packet(t, VIDEO_PID, 1, pts, dts, NONE);
		} else {
			packet(t, VIDEO_PID, 1, pts, dts, clock);
		}
		for (int i = rnd(12); i > 0; i--)
			packet(t + rnd(2) * 1500, VIDEO_PID, 0, NONE, NONE, NONE);
		packet(t + 20000, pcrPID, 0, NONE, NONE, clock + 20 * MS);
		packet(t + 20000, AUDIO_PID, 1, clock + 150 * MS, NONE, NONE);
		if (f % 2)
			packet(t + 21000, AUDIO_PID, 0, NONE, NONE, NONE);
		packet(t + 22000, 0x1fff, 0, NONE, NONE, NONE);

		for (int g = 0; (flags & GARBAGE) && g < 3; g++) {
			uint8_t pkt[188];
			for (int i = 0; i < 188; i++)
				pkt[i] = rnd(256);
			if (g) {
				/* Mostly valid, with a PES header anywhere */
				const int at = 4 + rnd(182);
				const uint16_t pid = rnd(3) ? VIDEO_PID + rnd(3) : rnd(8192);
				pkt[0] = 0x47;
				pkt[1] = 0x40 | (pid >> 8);
				pkt[2] = pid;
				memset(pkt + at, 0, 2);
				pkt[at + 2] = 1;
			}
			add_packet(pkt, t + 23000);
		}
	}

	/* The input ends part way through a packet. */
	reads[readCount - 1].bytes -= 88;
}

/* A clean stream, apart from one of each violation. See check_violations(). */
static void generate_violations(void)
{
	int64_t clock = 1000 * 90000LL, us = 1700000000123456LL, previousDTS = 0;

	seed = 1;
	memset(cc, 0, sizeof(cc));
	readCount = 0;

	for (int f = 0; f < 200; f++) {
		clock += 40 * MS;
		us += 40000;

		if (f == 110)
			clock += 500 * MS;            /* PCR jump, which is also a PCR interval */
		if (f == 170) {
			clock = 5000 * 90000LL;       /* Legal */
			signalDiscontinuity = 1;
		}

		int64_t dts = clock + 200 * MS;
		int64_t pts = dts + (f % 3 == 0 ? 120 : f % 3 == 1 ? 0 : 40) * MS;
		if (f == 50)
			pts = dts - 40 * MS;          /* PTS before DTS */
		if (f == 70)
			dts = previousDTS;            /* Decode order */
		previousDTS = dts;

		if (f != 91)                          /* PCR interval, with f == 90 below */
			packet(us, PCR_PID, 0, NONE, NONE, clock);

		if (f >= 20 && f < 26) {
			packet(us, VIDEO_PID, 0, NONE, NONE, NONE); /* Frame 19 is still arriving: late */
		} else if (f < 130 || f >= 150) {     /* PTS interval */
			packet(us, VIDEO_PID, 1, pts, pts == dts ? NONE : dts, NONE);
			packet(us, VIDEO_PID, 0, NONE, NONE, NONE);
		}
		if (f != 90)
			packet(us + 20000, PCR_PID, 0, NONE, NONE, clock + 20 * MS);
		packet(us + 20000, AUDIO_PID, 1, clock + 150 * MS, NONE, NONE);
	}
}

/* ---- Comparison ---- */

typedef int (*tool_main)(int argc, char *argv[]);

/* Runs a tool in its own directory, which gets its output and any files that it writes. */
static void run_expect(const char *dir, tool_main tool, char **args, int expected)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		clockUs = reads[0].us - 1000000;
		correctWraps = tool == clock_inspector;
		mkdir(dir, 0755);
		if (chdir(dir) != 0 || !freopen("stdout.txt", "w", stdout) ||
			(expected && !freopen("stderr.txt", "w", stderr)) || !(wsLog = fopen("websocket.txt", "w")))
			_exit(98);
		int ret = run_tool(tool, NULL, 0, 0, args);
		fflush(NULL);
		_exit(ret);
	}
	int status = 0;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != expected) {
		fprintf(stderr, "FAIL: %s status 0x%x\n", dir, status);
		failures++;
	}
}

static void run_in(const char *dir, tool_main tool, char **args)
{
	run_expect(dir, tool, args, 0);
}

static int count_files(const char *dir)
{
	int n = 0;
	DIR *d = opendir(dir);
	while (d && readdir(d))
		n++;
	if (d)
		closedir(d);
	return n - 2;
}

static int contains(const char *file, const char *text)
{
	char line[1024];
	int found = 0;
	FILE *fh = fopen(file, "r");
	while (fh && !found && fgets(line, sizeof(line), fh))
		found = strstr(line, text) != NULL;
	if (fh)
		fclose(fh);
	return found;
}

static int has_arg(char **args, const char *arg)
{
	for (int i = 0; args[i]; i++) {
		if (strcmp(args[i], arg) == 0)
			return 1;
	}
	return 0;
}

/* Rewrites tstools_clock_inspector's output as it would be if it allowed for the clocks wrapping.
 * Each PTS line has its error lines before it, and the BEHIND error is first. With -R, the PTS lines
 * are only printed at the end, so there's nothing to correct that error with, and it's removed.
 */
static void correct_wraps(const char *file, char **args)
{
	unsigned int pcrPID = 0x31;
	for (int i = 0; args[i]; i++) {
		if (strcmp(args[i], "-S") == 0)
			pcrPID = strtoul(args[i + 1], NULL, 16);
	}
	const int reordered = has_arg(args, "-R");
	const int warnings = !reordered && !has_arg(args, "-Z");

	char line[1024], errors[4096] = "";
	int havePCR = 0;
	FILE *in = fopen(file, "r"), *out = fopen("corrected.tmp", "w");
	if (!in || !out) {
		fprintf(stderr, "FAIL: can't correct %s\n", file);
		exit(1);
	}
	while (fgets(line, sizeof(line), in)) {
		unsigned int pid;
		int before = 0, after = 0;
		int64_t minus;

		if (sscanf(line, "SCR #%*d -- %*x %*d %x", &pid) == 1 && pid == pcrPID)
			havePCR = 1;

		if (strncmp(line, "!PTS #", 6) == 0 && strstr(line, " Error. ")) {
			if (strstr(line, "BEHIND the PCR"))
				continue;
			if (reordered)
				fputs(line, out);
			else
				strncat(errors, line, sizeof(errors) - strlen(errors) - 1);
			continue;
		}

		if (sscanf(line, "%*[PD]TS #%*s -- %*s %*s %*s %*s %*s %*s %*s%n %" SCNd64 " %*f%n", &before, &minus, &after) == 1 && after) {
			if (havePCR)
				minus = correct_wrap(minus);
			if (line[0] == 'P') {
				if (minus < 0 && warnings)
					fprintf(out, "!PTS #%.9s Error. BEHIND\n", line + 5);
				fputs(errors, out);
				errors[0] = 0;
			}
			fprintf(out, "%.*s %10" PRIi64 " %9.2f%s", before, line, minus, (double)minus / 27000.0, line + after);
			continue;
		}
		fputs(line, out);
	}
	fputs(errors, out);
	fclose(in);
	fclose(out);
	CHECK(rename("corrected.tmp", file) == 0);
}

/* expect: a string that must be in the output, so that empty output can't pass. */
static void compare(const char *stream, char **args, const char *expect)
{
	CHECK(system("rm -rf old new") == 0);
	run_in("old", clock_inspector, args);
	run_in("new", clock_inspector2, args);

	CHECK(system("grep '^[!+]SPEC' new/stdout.txt > spec.txt; grep -v '^[!+]SPEC' new/stdout.txt > stdout.tmp;"
		"mv stdout.tmp new/stdout.txt") == 0);
	if (has_arg(args, "-Z"))
		CHECK(!contains("spec.txt", "SPEC"));

	int found = contains("new/stdout.txt", expect);

	correct_wraps("old/stdout.txt", args);
	/* The corrected errors don't have the time that's at the end of the line. */
	CHECK(system(has_arg(args, "-R") ?
		"grep -v 'BEHIND the PCR' new/stdout.txt > stdout.tmp; mv stdout.tmp new/stdout.txt" :
		"sed 's/ The PTS is arriving BEHIND the PCR.*/ BEHIND/' new/stdout.txt > stdout.tmp; mv stdout.tmp new/stdout.txt") == 0);

	int same = system("diff -r old new | head -20 >&2; diff -r old new >/dev/null") == 0;
	if (!same || !found) {
		fprintf(stderr, "FAIL: %s stream:", stream);
		for (int i = 0; args[i]; i++)
			fprintf(stderr, " %s", args[i]);
		fprintf(stderr, ": %s '%s'\n", same ? "the output doesn't contain" : "the tools differ, expected", expect);
		failures++;
	}
}

#define ARGS(...) (char *[]){ "-i", "test.ts", "-B", "1000000000", "-T", "20260102030405", __VA_ARGS__, NULL }

static void compare_all(const char *stream, char *pcrPID)
{
	compare(stream, ARGS("-Z"), "pid: 0x0100");
	compare(stream, ARGS("-d"), "TS  #");
	compare(stream, ARGS("-s"), "SCR #");
	compare(stream, ARGS("-s", "-S", pcrPID, "-v"), "+STC");
	compare(stream, ARGS("-p"), "PTS #");
	compare(stream, ARGS("-p", "-S", pcrPID, "-W", "8080"), "+TS PCR computed bitrate");
	compare(stream, ARGS("-p", "-S", pcrPID, "-Y", "-Z", "-D", "100"), "SCR ticks to arrive");
	compare(stream, ARGS("-p", "-p", "-S", pcrPID, "-D", "0"), "PTS_DTS_flags");
	compare(stream, ARGS("-p", "-S", pcrPID, "-R"), "PTS #");
	compare(stream, ARGS("-p", "-S", pcrPID, "-L", "-A", "100"), "- Trend 'PTS 0x0100");
	compare(stream, ARGS("-p", "-S", pcrPID, "-L", "-L", "-L", "-A", "100"), "linear trend: DTS 0x0100");
	CHECK(count_files("new") >= 2 + 3); /* The output, and a CSV file for each trend */
	compare(stream, ARGS("-p", "-t", "3"), "PTS #");
}

/* The conformance checks on the last stream that was compared. */
static void check_spec(const char *text, int expected)
{
	if (contains("spec.txt", text) != expected) {
		fprintf(stderr, "FAIL: spec.txt %s '%s'\n", expected ? "doesn't contain" : "contains", text);
		failures++;
	}
}

static void check_violations(void)
{
	compare("violations", ARGS("-p", "-S", "0x31"), "PTS #");
	/* The generated PCRs have up to 11us of jitter. */
	check_spec("pid 0x0031 PCR interval is 59.99", 1);
	check_spec("pid 0x0031 PCR interval is 519.99", 1);
	check_spec("pid 0x0031 PCR jumped by 519.99", 1);
	check_spec("PTS #000000020 pid 0x0100 PES finished arriving ", 1);
	check_spec(" ms after its PTS, a decoder would underflow", 1); /* Frame 19 has no DTS */
	check_spec("pid 0x0100 PTS interval is 840.000 ms", 1);
	check_spec("pid 0x0100 Decode time didn't increase, it changed by 0.000 ms", 1);
	check_spec(" is before the DTS ", 1);
	/* And nothing else */
	check_spec("+SPEC pid: 0x0031 PCRs: 398 errors: interval 2, jump 1 (signalled clock changes: 1)", 1);
	check_spec("+SPEC pid: 0x0100 PTSs: 174 errors: decode order 1, PTS before DTS 1, PTS interval 1\n", 1);
	check_spec("errors: late 1 (lowest margin before decode: -", 1);
	check_spec("+SPEC pid: 0x0101 PTSs: 200 errors: decode order 0, PTS before DTS 0, PTS interval 0\n", 1);

	compare("violations", ARGS("-p", "-S", "0x31", "-Z"), "PTS #");

	/* tstools_clock_inspector doesn't have -I */
	run_in("limit", clock_inspector2, ARGS("-s", "-S", "0x31", "-I", "100"));
	CHECK(contains("limit/stdout.txt", "errors: interval 1, jump 1"));
	CHECK(!contains("limit/stdout.txt", "PCR interval is 59.99"));
}

/* ---- Input that isn't aligned to transport packets ---- */

#define STREAM_PACKETS 1000
static uint8_t stream[STREAM_PACKETS * 188 + 2000];

/* Replace the reads with this stream, in reads of this size. They all arrive at the same time, so
 * that the output doesn't depend on which read a packet is in.
 */
static void set_input(const uint8_t *data, int bytes, int readSize)
{
	readCount = 0;
	while (bytes > 0) {
		struct read_s *r = &reads[readCount++];
		r->us = 1700000000123456LL;
		r->bytes = bytes < readSize ? bytes : readSize;
		memcpy(r->data, data, r->bytes);
		data += r->bytes;
		bytes -= r->bytes;
	}
}

/* The clean stream, with this many bytes of text inserted, or bytes removed if it's negative.
 * G is the sync byte. One that's exactly 188 bytes before the stream can't be told from a packet,
 * so the lengths that are used here avoid that.
 */
static void set_input_edited(int at, int insert, int readSize)
{
	static uint8_t edited[sizeof(stream)];
	const char *text = " GStreamer: Got it. SRT source connected, writing to stdout. ";
	const int skip = insert < 0 ? -insert : 0, add = insert > 0 ? insert : 0;

	memcpy(edited, stream, at);
	for (int i = 0; i < add; i++)
		edited[at + i] = text[i % strlen(text)];
	memcpy(edited + at + add, stream + at + skip, STREAM_PACKETS * 188 - at - skip);
	set_input(edited, STREAM_PACKETS * 188 + insert, readSize);
}

/* Without the file positions, and what this tool says about the alignment. */
#define NORMALIZE "grep -v '^!SYNC' %s/stdout.txt | sed -E 's/^((SCR|PTS|DTS) #[0-9]+ -- )[0-9a-f]+ +[0-9]+/\\1/' > %s.txt"

/* Every packet has to be found, so the output is the same as for the clean stream. */
static void check_same_packets(const char *name)
{
	char cmd[512];
	run_in("sync", clock_inspector2, ARGS("-p", "-S", "0x31"));
	snprintf(cmd, sizeof(cmd), NORMALIZE "; diff aligned.txt sync.txt | head -5 >&2; cmp -s aligned.txt sync.txt", "sync", "sync");
	if (system(cmd) != 0) {
		fprintf(stderr, "FAIL: %s: the output isn't the same as when it's aligned\n", name);
		failures++;
	}
}

static void check_sync(void)
{
	char cmd[512], text[128];

	generate(1000 * 90000LL, 200, CLEAN);
	int bytes = 0;
	for (int i = 0; i < readCount && bytes < STREAM_PACKETS * 188; i++) {
		int n = reads[i].bytes;
		if (n > STREAM_PACKETS * 188 - bytes)
			n = STREAM_PACKETS * 188 - bytes;
		memcpy(stream + bytes, reads[i].data, n);
		bytes += n;
	}
	CHECK(bytes == STREAM_PACKETS * 188);

	set_input_edited(0, 0, 7 * 188);
	run_in("aligned", clock_inspector2, ARGS("-p", "-S", "0x31"));
	CHECK(!contains("aligned/stdout.txt", "!SYNC"));
	CHECK(contains("aligned/stdout.txt", "PTS #000000050"));
	snprintf(cmd, sizeof(cmd), NORMALIZE, "aligned", "aligned");
	CHECK(system(cmd) == 0);

	/* However it's split into reads */
	const int readSizes[] = { 1, 100, 187, 188, 189, 376, 1315 };
	for (int i = 0; i < 7; i++) {
		if (STREAM_PACKETS * 188 / readSizes[i] >= MAX_READS)
			continue;
		set_input_edited(0, 0, readSizes[i]);
		check_same_packets("read size");
		CHECK(!contains("sync/stdout.txt", "!SYNC"));
	}

	/* Text before the stream */
	const int inserts[] = { 1, 40, 187, 188, 190, 500, 564, 1316, 1999 };
	for (int i = 0; i < 9; i++) {
		set_input_edited(0, inserts[i], 7 * 188);
		check_same_packets("text at the start");
		CHECK(contains("sync/stdout.txt", "!SYNC No transport packet at position 0,"));
		snprintf(text, sizeof(text), "!SYNC Found transport packets at position %d, skipped %d bytes", inserts[i], inserts[i]);
		CHECK(contains("sync/stdout.txt", text));

		/* The positions are those in the file */
		snprintf(text, sizeof(text), "SCR #000000001 -- %011x %13d", inserts[i], inserts[i]);
		CHECK(contains("sync/stdout.txt", text));
	}
	set_input_edited(0, 40, 100);
	check_same_packets("text at the start, in small reads");

	/* Text between two packets, at each position in a read */
	for (int packet = 500; packet < 507; packet++) {
		set_input_edited(packet * 188, 40, 7 * 188);
		check_same_packets("text between packets");
		snprintf(text, sizeof(text), "!SYNC Found transport packets at position %d, skipped 40 bytes", packet * 188 + 40);
		CHECK(contains("sync/stdout.txt", text));
	}

	/* Bytes missing from the middle of a packet. Only that packet and the next can be affected. */
	for (int packet = 500; packet < 507; packet++) {
		set_input_edited(packet * 188 + 100, -50, 7 * 188);
		run_in("sync", clock_inspector2, ARGS("-p", "-S", "0x31"));
		snprintf(text, sizeof(text), "!SYNC No transport packet at position %d,", (packet + 1) * 188);
		CHECK(contains("sync/stdout.txt", text));
		snprintf(text, sizeof(text), "!SYNC Found transport packets at position %d, skipped 138 bytes", (packet + 2) * 188 - 50);
		CHECK(contains("sync/stdout.txt", text));
		CHECK(system("test $(grep -c '^!SYNC' sync/stdout.txt) = 2") == 0);
		/* No packets from pids that don't exist */
		CHECK(system("test $(grep -c '^pid: ' sync/stdout.txt) = $(grep -c '^pid: ' aligned/stdout.txt)") == 0);
	}

	/* A corrupt sync byte isn't a loss of alignment. The same as tstools_clock_inspector, wherever it
	 * is in a read, including the arrival times.
	 */
	for (int variant = 0; variant < 8; variant++) {
		generate(1000 * 90000LL, 200, CLEAN);
		for (int i = 20 + variant; i < readCount; i += 10) {
			const int last = (reads[i].bytes / 188 - 1) * 188;
			reads[i].data[variant % 2 ? 0 : last] = 0x46;
		}
		compare("corrupt sync byte", ARGS("-p", "-S", "0x31"), "PTS #");
		CHECK(!contains("new/stdout.txt", "!SYNC"));
	}

	/* When it's the last packet in the input, there isn't another one to wait for */
	generate(1000 * 90000LL, 200, CLEAN);
	reads[readCount - 1].bytes -= 100; /* Remove the incomplete packet */
	if (reads[readCount - 1].bytes == 0)
		readCount--;
	reads[readCount - 1].data[reads[readCount - 1].bytes - 188] = 0x46;
	compare("corrupt last packet", ARGS("-p", "-S", "0x31"), "PTS #");

	/* The stream ends while searching */
	static uint8_t zeros[5000];
	set_input_edited(0, 0, 7 * 188);
	reads[100].bytes = 7 * 188;
	readCount = 101;
	for (int i = 0; i < 3; i++) {
		reads[readCount] = reads[0];
		memset(reads[readCount++].data, 0, 7 * 188);
	}
	run_in("sync", clock_inspector2, ARGS("-p", "-S", "0x31"));
	snprintf(text, sizeof(text), "!SYNC No more transport packets, the search started at position %d", 101 * 7 * 188);
	CHECK(contains("sync/stdout.txt", text));

	/* Too short to search, but valid */
	for (int packets = 1; packets < 4; packets++) {
		set_input(stream, packets * 188, 7 * 188);
		run_in("sync", clock_inspector2, ARGS("-p", "-S", "0x31"));
		CHECK(contains("sync/stdout.txt", "SCR #000000001"));
		CHECK(!contains("sync/stdout.txt", "!SYNC"));
	}

	/* Not a transport stream */
	const int sizes[] = { 1, 187, 188, 563, 564, 5000 };
	for (int i = 0; i < 6; i++) {
		set_input(zeros, sizes[i], 7 * 188);
		run_expect("sync", clock_inspector2, ARGS("-p", "-S", "0x31"), 1);
		CHECK(contains("sync/stderr.txt", "doesn't contain any transport packets"));
	}

	/* An empty input isn't an error */
	set_input(zeros, 0, 7 * 188);
	run_in("sync", clock_inspector2, ARGS("-p", "-S", "0x31"));
}

static const struct
{
	const char *name;
	int64_t start;
	int frames;
	int flags;
	char *pcrPID;
} streams[] = {
	{ "clean",          1000 * 90000LL,          200, CLEAN,                         "0x31" },
	{ "clean-shared",   1000 * 90000LL,          200, SHARED_PCR,                    "0x100" },
	/* Every clock wraps, each at a different time. */
	{ "wrap",           PTS_WRAP - 3 * 90000LL,  200, CLEAN,                         "0x31" },
	{ "wrap-shared",    PTS_WRAP - 3 * 90000LL,  200, SHARED_PCR,                    "0x100" },
	{ "errors",         1000 * 90000LL,          600, ERRORS,                        "0x31" },
	{ "errors-shared",  1000 * 90000LL,          600, ERRORS | SHARED_PCR,           "0x100" },
	{ "garbage",        PTS_WRAP - 20 * 90000LL, 600, ERRORS | GARBAGE,              "0x31" },
	{ "garbage-shared", PTS_WRAP - 20 * 90000LL, 600, ERRORS | GARBAGE | SHARED_PCR, "0x100" },
};

/* Usage: test_clock_inspector2 [stream name]. The default is all of them. */
int main(int argc, char *argv[])
{
	char dir[] = "/tmp/test_clock_inspector2-XXXXXX";
	reads = calloc(MAX_READS, sizeof(*reads));
	if (!reads || !mkdtemp(dir) || chdir(dir) != 0) {
		fprintf(stderr, "FAIL: can't set up the test\n");
		return 1;
	}
	setenv("TZ", "UTC0", 1);

	int ran = 0;
	for (size_t i = 0; i < sizeof(streams) / sizeof(streams[0]); i++) {
		const char *name = streams[i].name;
		if (argc > 1 && strcmp(argv[1], name) != 0)
			continue;
		ran++;

		generate(streams[i].start, streams[i].frames, streams[i].flags);
		compare_all(name, streams[i].pcrPID);

		if (!(streams[i].flags & ERRORS)) {
			compare(name, ARGS("-p", "-S", streams[i].pcrPID), "PTS #");
			check_spec("!SPEC", 0);
			CHECK(!contains("new/stdout.txt", "BEHIND")); /* Including when the clocks wrap */
			check_spec("errors: late 0 (lowest margin before decode: ", 1);
		} else {
			compare(name, ARGS("-p", "-S", streams[i].pcrPID), "PTS #");
			check_spec("PCR jumped by", 1);
			check_spec("is before the DTS", 1);
			compare(name, ARGS("-p", "-S", streams[i].pcrPID), "BEHIND the PCR");
			compare(name, ARGS("-p", "-S", streams[i].pcrPID), "current 90KHz clock");
			compare(name, ARGS("-p", "-S", streams[i].pcrPID), "!CC Error");
			if (streams[i].flags & SHARED_PCR)
				compare(name, ARGS("-p", "-S", streams[i].pcrPID), "measured in SCR ticks");
		}
	}
	if (argc == 1 || strcmp(argv[1], "sync") == 0) {
		ran++;
		check_sync();
	}
	if (argc == 1 || strcmp(argv[1], "violations") == 0) {
		ran++;
		generate_violations();
		check_violations();
	}
	CHECK(ran > 0);

	if (failures) {
		fprintf(stderr, "The last comparison is in %s\n", dir);
	} else {
		CHECK(chdir("/") == 0);
		char cmd[128];
		snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
		CHECK(system(cmd) == 0);
	}
	free(reads);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

/* source-pcap must notice when a running capture fails, for example because the interface
 * went away. libpcap is replaced here, so that the failure can be triggered.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "source-pcap.h"

static int failures = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

#define GET(v) __atomic_load_n(&(v), __ATOMIC_SEQ_CST)
#define ADD(v) __atomic_add_fetch(&(v), 1, __ATOMIC_SEQ_CST)

/* ---- libpcap ---- */

static int dispatches, failAfter; /* Fail once this many calls succeeded. -1 is never. */
static int packets, errors;
static int fakeHandle;

int pcap_dispatch(pcap_t *p, int cnt, pcap_handler callback, u_char *user)
{
	int n = ADD(dispatches);
	if (failAfter >= 0 && n > failAfter)
		return -1;

	struct pcap_pkthdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	callback(user, &hdr, (const u_char *)"");
	usleep(1000);
	return 1;
}

pcap_t *pcap_create(const char *source, char *errbuf) { return (pcap_t *)&fakeHandle; }
char *pcap_geterr(pcap_t *p) { return "The interface disappeared"; }
int pcap_activate(pcap_t *p) { return 0; }
int pcap_compile(pcap_t *p, struct bpf_program *fp, const char *str, int optimize, bpf_u_int32 mask) { return 0; }
int pcap_lookupnet(const char *device, bpf_u_int32 *netp, bpf_u_int32 *maskp, char *errbuf) { return 0; }
int pcap_set_buffer_size(pcap_t *p, int size) { return 0; }
int pcap_set_immediate_mode(pcap_t *p, int mode) { return 0; }
int pcap_set_promisc(pcap_t *p, int promisc) { return 0; }
int pcap_set_snaplen(pcap_t *p, int snaplen) { return 0; }
int pcap_setfilter(pcap_t *p, struct bpf_program *fp) { return 0; }
int pcap_setnonblock(pcap_t *p, int nonblock, char *errbuf) { return 0; }
int pcap_stats(pcap_t *p, struct pcap_stat *ps) { memset(ps, 0, sizeof(*ps)); return 0; }
void networkInterfaceList() { }

/* ---- */

static void raw_cb(void *userContext, const struct pcap_pkthdr *hdr, const u_char *pkt, const struct pcap_stat *stats)
{
	ADD(packets);
}

static void error_cb(void *userContext)
{
	CHECK(userContext == &fakeHandle);
	ADD(errors);
}

static void run(int failAfterCalls, int withErrorCallback)
{
	struct ltntstools_source_pcap_callbacks_s cbs = { .raw = raw_cb };
	if (withErrorCallback)
		cbs.error = error_cb;
	dispatches = packets = errors = 0;
	failAfter = failAfterCalls;

	void *hdl = NULL;
	CHECK(ltntstools_source_pcap_alloc(&hdl, &fakeHandle, &cbs, "eth0", "udp", -1) == 0);
	usleep(100 * 1000);

	if (failAfterCalls < 0) {
		CHECK(GET(packets) > 0);
		CHECK(GET(errors) == 0);
	} else {
		/* One failure, reported once, and no more attempts */
		CHECK(GET(packets) == failAfterCalls);
		CHECK(GET(dispatches) == failAfterCalls + 1);
		CHECK(GET(errors) == withErrorCallback);
	}
	ltntstools_source_pcap_free(hdl); /* Must not hang, whether or not the thread already ended */
}

int main(void)
{
	alarm(20);
	run(-1, 1);
	run(5, 1);
	run(0, 1);
	run(5, 0);

	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

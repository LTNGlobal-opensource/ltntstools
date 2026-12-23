/* Stand-in for the libntt header, which most developers don't have. It declares only what
 * ntt_inspector.c uses. test_ntt_input.c implements it.
 */
#ifndef FAKE_NTT_H
#define FAKE_NTT_H

#include <stdint.h>

struct tissot_context
{
	void *user_ctx;
	void (*user_cb)(void *user_ctx, const char *json_buf);
	void (*log_cb)(void *p, int level, const char *fmt, ...);
};

struct tissot_context *tissot_alloc(void);
void tissot_free(struct tissot_context *ctx);
int tissot_parse_serial(struct tissot_context *ctx, const uint8_t *buf, int len);
char *tissot_stats_json(struct tissot_context *ctx);
char *tissot_stats_recent_json(struct tissot_context *ctx);

#endif /* FAKE_NTT_H */

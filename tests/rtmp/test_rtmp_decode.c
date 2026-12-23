/* Tests for rtmp_analyzer. Encodes video and audio in memory, then checks that rtmp_analyzer's
 * decode_frames() gives back every frame, including those the decoder holds
 * until it is flushed.
 */
#include "rtmp_analyzer.c"

#define FRAMES 25

static int failures = 0;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static AVCodecContext *open_decoder(enum AVCodecID id)
{
	const AVCodec *codec = avcodec_find_decoder(id);
	AVCodecContext *ctx = codec ? avcodec_alloc_context3(codec) : NULL;
	if (!ctx || avcodec_open2(ctx, codec, NULL) < 0) {
		fprintf(stderr, "FAIL: can't open the %s decoder\n", avcodec_get_name(id));
		exit(1);
	}
	return ctx;
}

/* Encodes one frame (NULL flushes) and decodes the result. Returns the number
 * of frames decoded.
 */
static int encode_decode(AVCodecContext *enc, AVCodecContext *dec, const AVFrame *in)
{
	int total = 0;
	AVPacket *p = av_packet_alloc();

	CHECK(avcodec_send_frame(enc, in) == 0);
	while (avcodec_receive_packet(enc, p) >= 0) {
		int n = decode_frames(dec, p);
		CHECK(n >= 0);
		total += n > 0 ? n : 0;
		av_packet_unref(p);
	}

	av_packet_free(&p);
	return total;
}

/* expectedWidth differs from the real width to test the format change path. */
static void test_video(int expectedWidth)
{
	AVCodecContext *enc = avcodec_alloc_context3(avcodec_find_encoder(AV_CODEC_ID_MPEG1VIDEO));
	enc->width = 64;
	enc->height = 48;
	enc->pix_fmt = AV_PIX_FMT_YUV420P;
	enc->time_base = (AVRational){ 1, 25 };
	enc->max_b_frames = 2; /* Reordering makes the decoder hold frames back. */
	CHECK(avcodec_open2(enc, NULL, NULL) == 0);
	AVCodecContext *dec = open_decoder(AV_CODEC_ID_MPEG1VIDEO);

	width = expectedWidth;
	height = enc->height;
	pix_fmt = enc->pix_fmt;
	CHECK(av_image_alloc(video_dst_data, video_dst_linesize, width, height, pix_fmt, 1) > 0);

	AVFrame *in = av_frame_alloc();
	in->width = enc->width;
	in->height = enc->height;
	in->format = enc->pix_fmt;
	CHECK(av_frame_get_buffer(in, 0) == 0);

	int decoded = 0;
	for (int i = 0; i < FRAMES; i++) {
		CHECK(av_frame_make_writable(in) == 0);
		memset(in->data[0], i * 8, in->linesize[0] * in->height);
		memset(in->data[1], 128, in->linesize[1] * in->height / 2);
		memset(in->data[2], 128, in->linesize[2] * in->height / 2);
		in->pts = i;
		decoded += encode_decode(enc, dec, in);
	}
	decoded += encode_decode(enc, dec, NULL);
	CHECK(decoded < FRAMES); /* Else the flush below isn't being tested. */

	int flushed = decode_frames(dec, NULL);
	CHECK(flushed > 0);
	CHECK(decoded + flushed == FRAMES);

	av_frame_free(&in);
	av_freep(&video_dst_data[0]);
	avcodec_free_context(&enc);
	avcodec_free_context(&dec);
}

static void test_bad_packet(void)
{
	AVCodecContext *dec = open_decoder(AV_CODEC_ID_MPEG1VIDEO);
	AVPacket *p = av_packet_alloc();

	/* Once flushed, a decoder refuses packets: the error must be returned. */
	CHECK(decode_frames(dec, NULL) == 0);
	CHECK(av_new_packet(p, 16) == 0);
	memset(p->data, 0, p->size);
	CHECK(decode_frames(dec, p) == AVERROR_EOF);

	av_packet_free(&p);
	avcodec_free_context(&dec);
}

static void test_audio(void)
{
	AVCodecContext *enc = avcodec_alloc_context3(avcodec_find_encoder(AV_CODEC_ID_MP2));
	enc->sample_fmt = AV_SAMPLE_FMT_S16;
	enc->sample_rate = 48000;
	enc->channels = 2;
	enc->channel_layout = AV_CH_LAYOUT_STEREO;
	enc->bit_rate = 128000;
	CHECK(avcodec_open2(enc, NULL, NULL) == 0);
	AVCodecContext *dec = open_decoder(AV_CODEC_ID_MP2);

	AVFrame *in = av_frame_alloc();
	in->nb_samples = enc->frame_size;
	in->format = enc->sample_fmt;
	in->channel_layout = enc->channel_layout;
	in->sample_rate = enc->sample_rate;
	CHECK(av_frame_get_buffer(in, 0) == 0);
	memset(in->data[0], 0, in->linesize[0]);

	int decoded = 0;
	for (int i = 0; i < FRAMES; i++) {
		in->pts = (int64_t)i * in->nb_samples;
		decoded += encode_decode(enc, dec, in);
	}
	decoded += encode_decode(enc, dec, NULL);
	decoded += decode_frames(dec, NULL);
	CHECK(decoded == FRAMES);

	av_frame_free(&in);
	avcodec_free_context(&enc);
	avcodec_free_context(&dec);
}

/* decode_packet() must pick the decoder from the packet's stream index. */
static void test_packet_routing(void)
{
	static struct stream_s strm;
	ltntstools_throughput_reset(&strm.bitrate_tp);
	ltntstools_throughput_reset(&strm.time_tp);

	video_dec_ctx = open_decoder(AV_CODEC_ID_MPEG1VIDEO);
	audio_dec_ctx = open_decoder(AV_CODEC_ID_MP2);
	video_stream_idx = 0;
	audio_stream_idx = 1;
	pkt = av_packet_alloc();
	CHECK(av_new_packet(pkt, 16) == 0);
	memset(pkt->data, 0, pkt->size);

	/* Only the video decoder is flushed, so only it refuses the packet. */
	CHECK(decode_frames(video_dec_ctx, NULL) == 0);
	pkt->stream_index = 0;
	CHECK(decode_packet(&strm) == AVERROR_EOF);
	pkt->stream_index = 1;
	CHECK(decode_packet(&strm) != AVERROR_EOF);
	pkt->stream_index = 2; /* Not audio or video: ignored. */
	CHECK(decode_packet(&strm) == 0);

	av_packet_free(&pkt);
	avcodec_free_context(&video_dec_ctx);
	avcodec_free_context(&audio_dec_ctx);
}

static void test_stream_lookup(void)
{
	CHECK(stream_lookup(-1) == NULL);
	CHECK(stream_lookup(0) == &g_streams[0]);
	CHECK(stream_lookup(MAX_STREAMS - 1) == &g_streams[MAX_STREAMS - 1]);
	CHECK(stream_lookup(MAX_STREAMS) == NULL);
}

static void test_av_offset(void)
{
	int64_t pts = 0, dts = 0;

	memset(g_streams, 0, sizeof(g_streams));
	struct stream_s *v = &g_streams[0], *a = &g_streams[1];
	v->pktCount = a->pktCount = 1;
	video_stream_idx = 0;
	audio_stream_idx = 1;

	v->lastPTS = 1080; v->lastDTS = 1040;
	a->lastPTS = 1000; a->lastDTS = 1000;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == 0 && pts == 80 && dts == 40);

	/* Audio ahead: small and negative. This used to be about 8.6 billion. */
	v->lastPTS = v->lastDTS = 1000;
	a->lastPTS = a->lastDTS = 1040;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == 0 && pts == -40 && dts == -40);

	/* Only one of the streams has wrapped its 32bit timestamp. */
	v->lastPTS = v->lastDTS = 10;
	a->lastPTS = a->lastDTS = (INT64_C(1) << 32) - 10;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == 0 && pts == 20 && dts == 20);
	v->lastPTS = v->lastDTS = (INT64_C(1) << 32) - 10;
	a->lastPTS = a->lastDTS = 10;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == 0 && pts == -20 && dts == -20);

	/* No packets from one stream yet, then audio-only and video-only. */
	a->pktCount = 0;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == -1);
	a->pktCount = 1;
	video_stream_idx = -1;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == -1);
	video_stream_idx = 0;
	audio_stream_idx = -1;
	CHECK(find_audio_to_video_drift_ms(&pts, &dts) == -1);
}

int main(void)
{
	frame = av_frame_alloc();

	test_video(64);
	test_video(32); /* Every frame is rejected, but decoding must carry on. */
	test_audio();
	test_bad_packet();
	test_packet_routing();
	test_stream_lookup();
	test_av_offset();

	av_frame_free(&frame);
	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}

/*
 * video_frames.c - drop_until_key: which frames are sent again and which are given up (DESIGN 7.3).
 * Part of the test suite: included by main.c, which see.
 *
 * Each case builds what it needs by hand - a sender alone, or a connection
 * object with the state a step reads - and returns at its first REQUIRE
 * that fails.
 */
/* a case stops at the first of these that fails */
#define REQUIRE(cond) do { if (!(cond)) { g_fail++; printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); return 1; } } while (0)

/* the sender's wait per frame: a frame counts once, when
 * its first segment goes out, with the time since anl_stream_send_frame */
static int sink(char *buf, int len, anl_t *w, void *user) { (void)buf; (void)len; (void)w; (void)user; return 0; }
static int send_wait(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    anl_stream_t *s;
    anl_stream_stats st;
    char data[3000] = {0};
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_setoutput(w, sink);
    anl_update(w, 1000);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 0 && st.wait_out_ms == 0);
    anl_update(w, 1070);
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 1 && st.wait_out_ms == 70);
    REQUIRE(anl_stream_send_frame(s, 0, data, 100, NULL) == ANL_OK);
    anl_update(w, 1100);
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 2 && st.wait_out_ms == 100);
    anl_release(w);
    return 0;
}
/* video frames (drop_until_key) are given up when a key frame is the shorter
 * way. A sender alone: nothing is acknowledged. */
static anl_stream_t *video_sender(anl_t **w, int max_age_ms)
{
    anl_config cfg;
    anl_stream_opt opt;
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    *w = anl_create(123, &cfg, NULL);
    if (*w == NULL) return NULL;
    anl_setoutput(*w, sink);
    anl_update(*w, 1000);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    opt.drop_until_key = 1;
    opt.max_age_ms = max_age_ms;
    return anl_stream_open(*w, &opt, &err);
}
/* a frame that waited past max_age goes out all the same; lost, it is sent
 * again once whatever its age, and given up at the next retransmission,
 * max_age after its first send */
static int one_retransmission(void)
{
    anl_t *w;
    anl_stream_t *s = video_sender(&w, 100);
    anl_stream_stats st;
    char data[300] = {0};
    uint32_t t, again = 0;
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
    anl_update(w, 1300);                /* waited 300 ms: three times max_age */
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 1 && st.wait_out_ms == 300 && st.frames_dropped == 0);
    for (t = 1310; t < 9000; t += 10) {
        anl_update(w, t);
        anl_flush(w);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK);
        if (st.retrans && !again) {     /* the first retransmission: long past max_age, nothing given up */
            again = t;
            REQUIRE(t > 1300 + 100 && st.retrans == 1 && st.frames_dropped == 0);
        }
        if (st.frames_dropped) break;
    }
    REQUIRE(again && st.frames_dropped == 1 && st.retrans == 1 && t > again);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    anl_release(w);
    return 0;
}
/* ... and past max_age it is still sent again while all that waits is less
 * than the key frame giving it up would cost: a still desktop's small frames
 * on a path gone for a moment (the last key frame, 1000 bytes, acknowledged
 * long ago: set by hand, the sender is alone). Kept no longer than
 * KEEP_MAX_MS; with more waiting than a key frame, given up as above */
static int small_frames_kept(void)
{
    char data[300] = {0};
    int more, before = g_fail;
    for (more = 0; more <= 1; more++) {
        anl_t *w;
        anl_stream_t *s = video_sender(&w, 100);
        anl_stream_stats st;
        uint32_t t;
        int i;
        REQUIRE(s);
        s->sm->key_bytes = 1000;
        for (i = 0; i < (more ? 4 : 1); i++) REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
        for (t = 1010; t < 60000; t += 10) {
            anl_update(w, t);
            anl_flush(w);
            REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK);
            if (st.frames_dropped) break;
        }
        if (more) {
            CHECK(st.frames_dropped >= 1 && t < 9000, "1200 bytes waiting, a key frame is 1000: given up at %u (%u frames)", t, (unsigned)st.frames_dropped);
        } else {
            CHECK(st.frames_dropped == 1 && st.retrans >= 3 && t > 1000 + KEEP_MAX_MS,
                  "300 bytes waiting, a key frame is 1000: given up at %u, sent again %u times", t, (unsigned)st.retrans);
            REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
        }
        anl_release(w);
    }
    return g_fail != before;
}
/* A frame over the window on a video stream is dropped,
 * the rest refused up to a key frame (ANL_ETOOBIG still tells why); frames
 * queued before it stay. Elsewhere only refused. */
static int oversized_frame(void)
{
    static char big[512 * 1500];
    char data[300] = {0};
    anl_t *w;
    anl_stream_t *s = video_sender(&w, 500);
    anl_stream_stats st;
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    anl_flush(w);                       /* out: a new key frame would replace it */
    REQUIRE(anl_stream_send_frame(s, 0, big, sizeof big, NULL) == ANL_ETOOBIG);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_dropped == 1);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, big, sizeof big, NULL) == ANL_ETOOBIG);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_dropped == 4 && st.frames_out == 3);
    anl_release(w);
    {
        anl_config cfg;
        anl_stream_opt opt;
        int err;
        anl_config_default(&cfg, ANL_ROLE_CLIENT);
        w = anl_create(124, &cfg, NULL);
        REQUIRE(w);
        anl_setoutput(w, sink);
        anl_update(w, 1000);
        anl_stream_opt_default(&opt, ANL_SEMI);
        s = anl_stream_open(w, &opt, &err);
        REQUIRE(s);
        REQUIRE(anl_stream_send_frame(s, 0, big, sizeof big, NULL) == ANL_ETOOBIG);
        REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_dropped == 0);
        anl_release(w);
    }
    return 0;
}
/* frames waiting to go: kept past max_age while they are less to send than
 * the last key frame, cut (and refused until a key frame) once they are more */
static int waiting_frames(void)
{
    char data[1000] = {0};
    int more;
    for (more = 0; more <= 1; more++) {
        anl_t *w;
        anl_stream_t *s = video_sender(&w, 500);
        anl_stream_stats st;
        int i, n = more ? 4 : 3;        /* 1200 or 900 bytes behind a key frame of 1000 */
        REQUIRE(s);
        REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, 1000, NULL) == ANL_OK);
        anl_flush(w);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 1);
        anl_update(w, 1010);
        for (i = 0; i < n; i++) REQUIRE(anl_stream_send_frame(s, 0, data, 300, NULL) == ANL_OK);
        anl_update(w, 1520);            /* nothing ran meanwhile: they waited 510 ms */
        anl_flush(w);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK);
        if (more) {
            REQUIRE(st.frames_dropped == 4 && st.frames_out == 1);
            REQUIRE(anl_stream_send_frame(s, 0, data, 300, NULL) == ANL_EDROPPED);
            REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, 1000, NULL) == ANL_OK);
            REQUIRE(anl_stream_send_frame(s, 0, data, 300, NULL) == ANL_OK);
        } else {
            REQUIRE(st.frames_dropped == 0 && st.frames_out == 4);
        }
        anl_release(w);
    }
    return 0;
}

static void test_video_frames(void)
{
    printf("[video frames: the wait before sending; a frame sent once is sent again; small frames kept; an oversized frame; frames waiting to go]\n");
    (void)send_wait();
    (void)one_retransmission();
    (void)small_frames_kept();
    (void)oversized_frame();
    (void)waiting_frames();
}

/*
 * repaired.c - datagrams repaired on the way (a relay's hop repair): their echoes and ACKs (DESIGN 6.3).
 * Part of the test suite: included by main.c, which see.
 *
 * Each case builds what it needs by hand - a sender alone, or a connection
 * object with the state a step reads - and returns at its first REQUIRE
 * that fails.
 */

/* The datagrams one side put out, for the other to take
 * in, in any order */
typedef struct wire { char d[32][1500]; int len[32], n; } wire;
static int capture(char *buf, int len, anl_t *w, void *user)
{
    wire *x = user;
    (void)w;
    if (x->n < 32 && len <= 1500) { memcpy(x->d[x->n], buf, (size_t)len); x->len[x->n++] = len; }
    return 0;
}
static void deliver(anl_t *to, wire *x, int from, int end)
{
    int i;
    for (i = from; i < end; i++) anl_input(to, x->d[i], x->len[i]);
}
/* the echo of a datagram that arrived behind one sent after it (repaired on
 * the way) is not a round-trip sample; the RTO waits for the next such one */
static int late_echo(void)
{
    static wire ab, ba;
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *a, *b;
    anl_stream_t *s;
    char data[100] = {0};
    int err, first;
    ab.n = ba.n = 0;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    a = anl_create(123, &cfg, &ab);
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    b = anl_create(123, &cfg, &ba);
    REQUIRE(a && b);
    anl_setoutput(a, capture);
    anl_setoutput(b, capture);
    anl_update(a, 1000);
    anl_update(b, 1000);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(a, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    anl_flush(a);
    first = ab.n;                           /* the frame's datagram, and the connection's own first ones */
    REQUIRE(first >= 1);
    anl_update(a, 1020);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
    anl_flush(a);
    REQUIRE(ab.n == first + 1);
    anl_update(b, 1100);                    /* the second frame arrives first */
    deliver(b, &ab, first, ab.n);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1200);
    deliver(a, &ba, 0, ba.n);
    ba.n = 0;
    REQUIRE(a->last_rtt == 180 && a->rx_srtt == 180);
    anl_update(b, 1300);                    /* the first, 300 ms after it was sent */
    deliver(b, &ab, 0, first);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1400);
    deliver(a, &ba, 0, ba.n);
    REQUIRE(a->last_rtt == 180 && a->rx_srtt == 180);    /* not 400 */
    REQUIRE(((anl_stream *)s)->nsnd_buf == 0);           /* both acknowledged all the same */
    /* ... but the RTO waits as long as that one took, while such datagrams come */
    REQUIRE(a->rx_late == 220 && a->rx_rto >= 400);
    a->rx_rttval = 0;
    rto_set(a);
    REQUIRE(a->rx_rto == 180 + 220 + 2 * (int32_t)a->interval);
    anl_update(a, 1400 + LATE_KEEP_MS + 1);
    rto_set(a);
    REQUIRE(a->rx_late == 0 && a->rx_rto < 400);
    anl_release(a);
    anl_release(b);
    return 0;
}
/* a burst's rate is measured from the segments acknowledged in the order
 * sent: one acknowledged behind a later one (repaired on the way) says when
 * its repair came. White box: the burst's segments are made by hand. */
static int burst_order(void)
{
    anl_t *w;
    anl_stream_t *s = video_sender(&w, 500);
    anl_seg seg[3];
    uint32_t counted;
    int i;
    REQUIRE(s);
    memset(seg, 0, sizeof seg);
    w->burst_id = 7;
    w->disp_ts = 0;
    ST_CLR(w->bbr_f, BBR_F_BURST_DONE);
    for (i = 0; i < 3; i++) {
        seg[i].burst_id = 7;
        seg[i].xmit = 1;
        seg[i].len = 1000;
    }
    seg[0].rs_sent = 1000;
    seg[1].rs_sent = 3000;
    seg[2].rs_sent = 2000;                  /* sent before seg[1] */
    burst_on_acked(w, &seg[0]);
    REQUIRE(w->disp_ts != 0 && w->disp_bytes == 0);
    anl_update(w, 1010);
    burst_on_acked(w, &seg[1]);
    counted = w->disp_bytes;
    REQUIRE(counted == seg_wire(&seg[1]));
    anl_update(w, 1250);                    /* a hop's round trip later */
    burst_on_acked(w, &seg[2]);
    REQUIRE(w->disp_bytes == counted && !ST_ON(w->bbr_f, BBR_F_BURST_DONE));
    seg[2].rs_sent = 4000;                  /* in order: counted */
    burst_on_acked(w, &seg[2]);
    REQUIRE(w->disp_bytes == 2 * counted);
    anl_release(w);
    return 0;
}

static void test_repaired_datagrams(void)
{
    printf("[repaired on the way: a late echo is no RTT sample, the RTO waits for it; a burst's rate from ACKs in the order sent]\n");
    (void)late_echo();
    (void)burst_order();
}

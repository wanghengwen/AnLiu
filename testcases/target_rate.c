/*
 * target_rate.c - target_rate over a sparse, bursty source and a path that changes (DESIGN 6.8, 6.10, 10.1).
 * Part of the test suite: included by main.c, which see.
 *
 * Each case builds what it needs by hand - a sender alone, or a connection
 * object with the state a step reads - and returns at its first REQUIRE
 * that fails.
 */

/* the steps counted with an ANL_RATE_* bit */
static uint32_t why_n(const anl_t *w, int bit) { int k = 0; while (!(bit >> k & 1)) k++; return w->rate.n_why[k]; }
#define WHYN(w, bit) why_n(&(w), bit)

/* After a path switch (ANL_OPT_PATH) the echo of a datagram sent before it
 * is the old path's round trip: what sat in that path's queue arrives late,
 * and is no sample of the new path, nor a datagram repaired on the way. The
 * mark does not outlive RTO_MAX (the clock would wrap it into the future). */
static int old_path_echo(void)
{
    static wire ab, ba;
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *a, *b;
    anl_stream_t *s;
    char data[100] = {0};
    int err, first, second;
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
    anl_stream_opt_default(&opt, ANL_RELIABLE);
    opt.flush_on_send = 0;
    s = anl_stream_open(a, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send(s, data, sizeof data) == ANL_OK);
    anl_flush(a);
    first = ab.n;
    REQUIRE(first >= 1);
    anl_update(b, 1010);
    deliver(b, &ab, 0, first);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1020);
    deliver(a, &ba, 0, ba.n);
    ba.n = 0;
    REQUIRE(a->rx_srtt == 20 && ((anl_stream *)s)->nsnd_buf == 0);
    anl_update(a, 1040);                    /* sent into the old path's queue */
    REQUIRE(anl_stream_send(s, data, sizeof data) == ANL_OK);
    anl_flush(a);
    second = ab.n;
    REQUIRE(second > first && ((anl_stream *)s)->nsnd_buf == 1);
    anl_update(a, 1100);
    REQUIRE(anl_set_option(a, ANL_OPT_PATH, 0) == 0);
    REQUIRE(a->rx_srtt == 0 && a->path_ts != 0);
    anl_update(b, 1500);                    /* the old path delivers it 460 ms late */
    deliver(b, &ab, first, second);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1510);
    deliver(a, &ba, 0, ba.n);
    ba.n = 0;
    REQUIRE(((anl_stream *)s)->nsnd_buf == 0);                              /* acknowledged all the same */
    REQUIRE(a->rx_srtt == 0 && a->last_rtt == 0 && a->rx_late == 0);        /* not 470 */
    ab.n = 0;
    anl_update(a, 1600);                    /* the new path's own round trip is taken */
    REQUIRE(anl_stream_send(s, data, sizeof data) == ANL_OK);
    anl_flush(a);
    REQUIRE(ab.n >= 1);
    anl_update(b, 1610);
    deliver(b, &ab, 0, ab.n);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1620);
    deliver(a, &ba, 0, ba.n);
    REQUIRE(a->last_rtt == 20 && a->rx_srtt == 20);
    REQUIRE(echo_old_path(a, 1040) && !echo_old_path(a, 1100) && a->path_ts != 0);
    anl_update(a, 1100 + RTO_MAX + 2);
    REQUIRE(!echo_old_path(a, 1040) && a->path_ts == 0);
    anl_release(a);
    anl_release(b);
    return 0;
}
/* The receiver's base transit (the minimum of 5..10 s) starts again with the
 * path: a slower path's propagation time is not queueing, and its frames
 * are not late by the difference. */
static int path_transit(void)
{
    static wire ab, ba;
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *a, *b;
    anl_stream_t *s;
    anl_stream *r;
    char data[100] = {0};
    int err, i, from;
    uint32_t t = 1000;
    ab.n = ba.n = 0;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    a = anl_create(123, &cfg, &ab);
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    b = anl_create(123, &cfg, &ba);
    REQUIRE(a && b);
    anl_setoutput(a, capture);
    anl_setoutput(b, capture);
    anl_update(a, t);
    anl_update(b, t);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(a, &opt, &err);
    REQUIRE(s);
    for (i = 0; i < 6; i++, t += 40) {      /* 5 ms one way, then (i >= 3) another path: 200 ms */
        int owd = i < 3 ? 5 : 200;
        if (i == 3) REQUIRE(anl_set_option(b, ANL_OPT_PATH, 0) == 0);
        if (i == 5) owd += 30;              /* and this path's own queue shows above it */
        anl_update(a, t);
        from = ab.n;
        REQUIRE(anl_stream_send_frame(s, i ? 0 : ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
        anl_flush(a);
        REQUIRE(ab.n > from);
        anl_update(b, t + (uint32_t)owd);
        deliver(b, &ab, from, ab.n);
        r = sget(b, ((anl_stream *)s)->sid);
        REQUIRE(r != NULL && r->rpm != NULL);
        /* (the first frame closed an interval of its own) */
        if (i == 2) { REQUIRE(r->rpm->rp_fn == 2 && r->rpm->rp_fmax == 0); r->rpm->rp_fsum = r->rpm->rp_fn = r->rpm->rp_fmax = 0; }
        if (i == 4) REQUIRE(r->rpm->rp_fn == 2 && r->rpm->rp_fmax == 0);        /* not 195 */
        if (i == 5) REQUIRE(r->rpm->rp_fn == 3 && r->rpm->rp_fmax == 30);
        ba.n = 0;
    }
    anl_release(a);
    anl_release(b);
    return 0;
}
/* A burst after a quiet spell (a desktop that changes after standing
 * still): its delivery shows a round trip later, two rate steps at 400 ms,
 * and is no shortage then - the target stays; four fifths of it lost is:
 * capped at what the path delivers, again once the first cap shows. While
 * still, the target does not grow */
static int quiet_burst(void)
{
    anl_t w;
    uint32_t start = 200000, cap = 0;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 300000; w.net_sample_ts = 1;
    w.rx_srtt = 400; w.rate.rtt_min = w.rate.rtt_old = 400;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = start;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 8000;     /* audio alone */
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 8000;
    w.app_limited = 1;
    w.current += 200;                           /* still: the target holds */
    w.sent_wire += 1600; w.tx_payload += 1600;
    w.delivered += 1600; w.rate.delivered_pay += 1600;
    rate_update(&w);
    CHECK(w.rate.target == start, "still: target %u", w.rate.target);
    for (i = 0; i < 4; i++) {                   /* video at 110 KB/s */
        uint32_t got = i < 2 ? 1600 : 22000;
        w.current += 200;
        w.sent_wire += 22000; w.tx_payload += 22000;
        w.delivered += got; w.rate.delivered_pay += got;
        rate_update(&w);
        CHECK(w.rate.target == start, "burst step %d: target %u", i, w.rate.target);
    }
    for (i = 0; i < 16; i++) {                  /* a fifth of it delivered, the rest lost */
        w.current += 200;
        w.sent_wire += 22000; w.tx_payload += 22000;
        w.delivered += 4400; w.rate.delivered_pay += 4400;
        w.lost_bytes += 17600;
        rate_update(&w);
        if (i == 5) cap = w.rate.target;
    }
    CHECK(cap < start / 2 && cap >= 22000 * 9 / 10, "four fifths lost: capped at what arrives, target %u", cap);
    CHECK(w.rate.target < cap, "... and still at the lower rate: target %u of %u", w.rate.target, cap);
    return g_fail != before;
}

/* A queue in the round trip: the target is under what the path delivers by
 * the queue's share (a quarter at most), so that the queue drains */
static int standing_queue(void)
{
    anl_t w;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 300000; w.net_sample_ts = 1;
    w.rx_srtt = 800; w.rate.rtt_min = w.rate.rtt_old = 400;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 200000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 200000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 200000;
    w.current += 200;
    w.sent_wire += 40000; w.tx_payload += 40000;
    w.delivered += 40000; w.rate.delivered_pay += 40000;
    rate_update(&w);
    /* no evidence yet that the queue is ours: held */
    CHECK(w.rate.target == 200000, "queue 400 of 800 ms, first step: target %u", w.rate.target);
    /* loaded rounds with a queue in a row (bbr_round_end): the queue's share too */
    w.qsig_rounds = 2; w.qsig_ts = w.current | 1; w.qsig_first = w.qsig_ts - 600;
    w.rate.target = 200000;
    w.current += 200;
    w.sent_wire += 40000; w.tx_payload += 40000;
    w.delivered += 40000; w.rate.delivered_pay += 40000;
    w.qsig_ts = w.current | 1;
    rate_update(&w);
    CHECK(w.rate.target >= 80000 && w.rate.target <= 100000, "queue 400 of 800 ms: target %u", w.rate.target);
    w.rate.rtt_min = w.rate.rtt_old = 50;       /* a short path: a quarter, but half at most a step */
    w.qsig_ts = (w.current + 200) | 1;
    w.rate.target = 200000;
    w.current += 200;
    w.sent_wire += 40000; w.tx_payload += 40000;
    w.delivered += 40000; w.rate.delivered_pay += 40000;
    rate_update(&w);
    CHECK(w.rate.target == 100000, "queue 750 of 800 ms, at most half a step: target %u", w.rate.target);
    return g_fail != before;
}

/* A receiver's radio dozing between a still desktop's packets: srtt 300 ms
   on a 6 ms path while a segment or two is in flight - the target holds
   ; the same round trip under a busy sender with loaded rounds
   behind it is still cut */
static int dozing_receiver(void)
{
    anl_t w;
    int before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 300; w.rate.rtt_min = w.rate.rtt_old = 6;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 2000000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 300;
    w.app_limited = 1; w.inflight_segs = 1;
    w.current += 200;
    w.sent_wire += 60; w.tx_payload += 60;
    w.delivered += 60; w.rate.delivered_pay += 60;
    rate_update(&w);
    CHECK(w.rate.target == 2000000, "still desktop, dozing receiver: target %u", w.rate.target);
    w.inflight_segs = 10;                       /* busy: 40 KB/s, many in flight */
    w.current += 200;
    w.qsig_rounds = 2; w.qsig_ts = w.current | 1; w.qsig_first = w.qsig_ts - 600;   /* loaded rounds behind the queue (light, without them: held) */
    w.sent_wire += 8000; w.tx_payload += 8000;
    w.delivered += 8000; w.rate.delivered_pay += 8000;
    rate_update(&w);
    CHECK(w.rate.target < 2000000, "busy sender, same round trip: target %u", w.rate.target);
    return g_fail != before;
}

/* Wi-Fi jitter on a 3 ms path: srtt 40 ms. Sending light (a still desktop)
 * the target holds; loaded (motion) without evidence the queue is ours it
 * holds too;
 * with loaded rounds in a row behind a queue it takes the queue's share.
 * A first target is still set */
static int jitter_step(anl_t *w, uint32_t bytes)
{
    w->current += 200;
    w->sent_wire += bytes; w->tx_payload += bytes;
    w->delivered += bytes; w->rate.delivered_pay += bytes;
    rate_update(w);
    return 0;
}

static int wifi_jitter(void)
{
    anl_t w;
    int before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 40; w.rate.rtt_min = w.rate.rtt_old = 3; w.min_rtt = 3;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 2000000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 5000;
    for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
    jitter_step(&w, 1000);                     /* 5 kB/s */
    CHECK(w.rate.target == 2000000, "light, jitter: target %u", w.rate.target);
    CHECK(WHYN(w, ANL_RATE_NOEV) == 1, "light, jitter: counted %u", WHYN(w, ANL_RATE_NOEV));
    /* motion: 16 Mbit/s, the target, all delivered (a quarter of it is above
       the floor, BBR's smallest window at 40 ms: 120 kB/s) */
    w.rate.pay_avg = w.rate.dlv_avg = 2000000;
    for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000000;
    jitter_step(&w, 400000);
    CHECK(w.rate.target == 2000000, "loaded, jitter: target %u", w.rate.target);
    w.rate.target = 2000000;
    w.qsig_rounds = 2; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 400000);
    CHECK(w.rate.target == 1000000, "loaded, a queue two rounds: half a step, target %u", w.rate.target);
    /* light, but the queue lasts: no hold */
    w.rate.target = 2000000;
    w.rate.pay_avg = w.rate.dlv_avg = 5000;
    for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
    w.qsig_ts = (w.current + 200) | 1;
    jitter_step(&w, 1000);
    CHECK(w.rate.target < 2000000, "light, a queue two rounds: target %u", w.rate.target);
    /* delivery short one step (ACKs held back): no evidence yet; two in a
       row are - and no cap: that goes by loss */
    {
        uint32_t ev = WHYN(w, ANL_RATE_EV_SHORT), dlv = WHYN(w, ANL_RATE_CAP);
        w.rate.target = 20000; w.qsig_rounds = 0;      /* sending a quarter of it: loaded */
        w.rate.pay_avg = 5000; w.rate.dlv_avg = 1000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
        jitter_step(&w, 1000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev && w.rate.short_steps == 1, "delivery short one step: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target == 20000, "delivery short one step: not capped, target %u", w.rate.target);
        w.rate.dlv_avg = 1000; w.rate.target = 20000;
        jitter_step(&w, 1000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev + 1, "delivery short two steps: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        dlv = WHYN(w, ANL_RATE_CAP);
        /* ... sending a 400th of the target (an app in the background, a
           still desktop): the few bytes are no evidence - held,
           not cut, not capped */
        w.rate.target = 2000000;
        w.rate.pay_avg = 5000; w.rate.dlv_avg = 1000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
        ev = WHYN(w, ANL_RATE_EV_SHORT);
        jitter_step(&w, 1000);
        w.rate.dlv_avg = 1000;
        jitter_step(&w, 1000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev && w.rate.short_steps == 0, "delivery short, the app near idle: no evidence (%u)", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target == 2000000 && WHYN(w, ANL_RATE_CAP) == dlv, "delivery short, the app near idle: held, target %u", w.rate.target);
    }
    /* loaded, delivery short two steps in a row, no queue and nothing lost
       (ACKs held back for longer): evidence, and no cap */
    {
        w.rx_srtt = 3; w.qsig_rounds = 0; w.rate.short_steps = 0;
        w.rate.target = 2000000; w.rate.pre_cut = 0; w.rate.restore_ts = 0;
        uint32_t dlv0 = WHYN(w, ANL_RATE_CAP), ev0 = WHYN(w, ANL_RATE_EV_SHORT);
        for (int k = 0; k < 2; k++) {
            w.rate.pay_avg = 1800000; w.rate.dlv_avg = 600000;
            for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 1800000;
            w.current += 200;                   /* 360 kB sent, 120 kB arrived */
            w.sent_wire += 360000; w.tx_payload += 360000;
            w.delivered += 120000; w.rate.delivered_pay += 120000;
            rate_update(&w);
        }
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev0 + 1 && WHYN(w, ANL_RATE_CAP) == dlv0 && w.rate.ceil_ts == 0 && w.rate.target >= 2000000,
              "loaded, delivery short two steps, nothing lost: no cap, target %u", w.rate.target);
        ST_CLR(w.rate.f, CS_F_SHORT);
        w.rx_srtt = 40;
    }
    /* the same with a queue (a bottleneck that got slower): capped at what
       arrived, no ceiling; once delivery keeps up again and the queue is
       gone, back to the target before the cap */
    {
        w.qsig_rounds = 0; w.rate.short_steps = 0;
        w.rate.target = 2000000; w.rate.pre_cut = 0; w.rate.restore_ts = 0;
        uint32_t dlv0 = WHYN(w, ANL_RATE_CAP);
        for (int k = 0; k < 2; k++) {
            w.rate.pay_avg = 1800000; w.rate.dlv_avg = 600000;
            for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 1800000;
            w.current += 200;                   /* 360 kB sent, 120 kB arrived */
            w.sent_wire += 360000; w.tx_payload += 360000;
            w.delivered += 120000; w.rate.delivered_pay += 120000;
            rate_update(&w);
        }
        CHECK(w.rate.target <= 600000 && WHYN(w, ANL_RATE_CAP) > dlv0 && w.rate.ceil_ts == 0 && w.rate.pre_cut == 2000000,
              "queued, delivery short two steps: capped, target %u, back to %u", w.rate.target, w.rate.pre_cut);
        ST_CLR(w.rate.f, CS_F_SHORT);           /* the capacity test over (it set it: frames waited) */
        w.rx_srtt = 3;
        for (int k = 0; k < 3; k++) {
            w.rate.pay_avg = w.rate.dlv_avg = 400000;
            for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
            jitter_step(&w, 80000);
        }
        CHECK(w.rate.target >= 2000000 && w.rate.pre_cut == 0, "delivery keeping up again: back, target %u", w.rate.target);
        w.rx_srtt = 40;
    }
    /* over a quarter lost on one step: no evidence yet; two in a row are.
       A packet a step and one lost (a still desktop): under BBR's smallest
       window a step there is no telling */
    {
        uint32_t ev = WHYN(w, ANL_RATE_EV_SHORT);
        w.rate.target = 2000000; w.qsig_rounds = 0; w.rate.short_steps = 0;
        w.rate.pay_avg = w.rate.dlv_avg = 100000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 100000;
        w.rate.lost_avg = w.rate.wire_avg = 0;
        w.lost_bytes += 20000;                          /* 100 kB/s through, as much lost */
        jitter_step(&w, 20000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev && w.rate.lossy_steps == 1, "a quarter lost one step: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target == 2000000, "a quarter lost one step: target %u", w.rate.target);
        w.lost_bytes += 20000;
        jitter_step(&w, 20000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev + 1, "a quarter lost two steps: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target < 2000000, "a quarter lost two steps: target %u", w.rate.target);
        w.rate.target = 2000000;
        w.rate.pay_avg = w.rate.dlv_avg = 6000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 6000;
        w.rate.lost_avg = w.rate.wire_avg = 0; w.rate.ceil_ts = 0; w.rate.ceil_ms = 0;
        for (int k = 0; k < 20; k++) {
            w.lost_bytes += 1200;
            jitter_step(&w, 1200);
        }
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev + 1 && w.rate.lossy_steps == 0, "a packet a step, one lost: no evidence (%u)", WHYN(w, ANL_RATE_EV_SHORT) - ev - 1);
        CHECK(w.rate.target == 2000000, "a packet a step, one lost: held, target %u", w.rate.target);
    }
    /* the first target after the model was measured: set, not held at 0 */
    w.rate.target = 0; w.qsig_rounds = 0;
    ST_CLR(w.rate.f, RATE_F_MEASURED);
    jitter_step(&w, 1000);
    CHECK(w.rate.target != 0, "first target: %u", w.rate.target);
    return g_fail != before;
}

/* The window over a jittery round trip: the model's rate over srtt, as far
 * as BBR_JITTER_MS above the model's RTT - on Wi-Fi (min_rtt 8 ms, srtt
 * 60 ms) 2 x bw x min_rtt is 13 segments and holds a 6 Mbit/s model to
 * 2.6. Not past the bound when srtt is a real queue's (300 ms), nothing on
 * a long path (2 x BDP is more already), and PROBE_RTT still drains */
static int jitter_window(void)
{
    anl_t w;
    int before = g_fail;
    uint32_t short_path;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.avg_seg = 1200; w.interval = 5; w.init_cwnd = 10;
    w.btl_bw = 750000; w.net_sample_ts = 1; w.net_round = 1; w.round_count = 2;
    w.cwnd_gain = BBR_CWND_GAIN; w.bbr_state = ANL_BBR_PROBE_BW; w.lt.state = LT_WATCH;
    w.min_rtt = 8; w.rx_srtt = 8;
    bbr_set_cwnd(&w);
    short_path = w.cwnd;
    CHECK(short_path == 2 * 750000 * 8 / 1000 / 1200 + 3, "srtt at min_rtt: 2 x BDP + quanta, cwnd %u", short_path);
    w.rx_srtt = 60;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 750000 * 58 / 1000 / 1200 + 3, "srtt 60 ms on a minimum of 8: the model's rate over %u ms, cwnd %u", 8 + BBR_JITTER_MS, w.cwnd);
    w.rx_srtt = 40;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 750000 * 40 / 1000 / 1200 + 3, "srtt 40 ms: the model's rate over srtt, cwnd %u", w.cwnd);
    w.rx_srtt = 300;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 750000 * 58 / 1000 / 1200 + 3, "srtt 300 ms: bounded, cwnd %u", w.cwnd);
    w.bbr_state = ANL_BBR_PROBE_RTT;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd < short_path, "PROBE_RTT: half the BDP still, cwnd %u", w.cwnd);
    w.bbr_state = ANL_BBR_PROBE_BW;
    w.min_rtt = 400; w.rx_srtt = 700;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 2 * 750000 * 400 / 1000 / 1200 + 3, "a 400 ms path: 2 x BDP as before, cwnd %u", w.cwnd);
    return g_fail != before;
}

/* A 1 Mbit/s policer on a 400 ms path, 2 Mbit/s sent: half is lost and no
 * queue shows. Two steps of it cap the target at what the path delivers,
 * and that is the ceiling: no target above it while it holds, no cap again
 * before the first shows, no return to the target before it. After
 * RATE_CEIL_MS the target grows again; the policer met again holds twice as
 * long, and a still desktop does not age that one */
static void loss_step(anl_t *w, uint32_t bytes, uint32_t lost)
{
    w->current += 200;
    w->sent_wire += bytes + lost; w->tx_payload += bytes + lost;
    w->delivered += bytes; w->rate.delivered_pay += bytes;
    w->lost_bytes += lost;
    rate_update(w);
}

static int loss_ceiling(void)
{
    anl_t w;
    uint32_t ceil;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 400000; w.net_sample_ts = 1;
    w.rx_srtt = 400; w.rate.rtt_min = w.rate.rtt_old = 400; w.min_rtt = 400;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 250000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    loss_step(&w, 25000, 25000);
    CHECK(w.rate.target >= 250000 && w.rate.ceil_ts == 0, "half lost one step: target %u", w.rate.target);
    loss_step(&w, 25000, 25000);
    ceil = w.rate.ceil;
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && w.rate.target == ceil && ceil < 250000 && ceil >= 125000 * 9 / 10,
          "half lost two steps: capped, target %u, ceiling %u", w.rate.target, ceil);
    CHECK(w.rate.ceil_ms == RATE_CEIL_MS && w.rate.pre_cut == 0, "the ceiling holds %u ms, nothing to come back to (%u)", w.rate.ceil_ms, w.rate.pre_cut);
    for (i = 0; i < 5; i++) loss_step(&w, 25000, 25000);       /* its effect not shown yet: 1 s */
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && w.rate.target == ceil, "still losing within a round trip and a second: one cap, target %u", w.rate.target);
    for (i = 0; i < 10; i++) loss_step(&w, ceil / 5, 0);        /* sending the ceiling, all delivered */
    CHECK(w.rate.target == ceil && WHYN(w, ANL_RATE_CEIL) >= 10, "delivering: held under the ceiling, target %u", w.rate.target);
    for (i = 0; i < RATE_CEIL_MS / 200; i++) loss_step(&w, 1000, 0);   /* a still desktop, RATE_CEIL_MS */
    for (i = 0; i < 5; i++) loss_step(&w, ceil / 4, 0);
    CHECK(w.rate.target > ceil, "RATE_CEIL_MS on: growing again, target %u of %u", w.rate.target, ceil);
    for (i = 0; i < 10 && WHYN(w, ANL_RATE_CAP) == 1; i++) loss_step(&w, 25000, 25000);
    ceil = w.rate.ceil;
    CHECK(WHYN(w, ANL_RATE_CAP) == 2 && w.rate.ceil_ms == 2 * RATE_CEIL_MS, "the policer again: capped (%u), held %u ms",
          WHYN(w, ANL_RATE_CAP), w.rate.ceil_ms);
    for (i = 0; i < 600; i++) loss_step(&w, 1000, 0);           /* a still desktop, two minutes */
    for (i = 0; i < 10; i++) loss_step(&w, ceil / 4, 0);
    CHECK(w.rate.target == ceil, "after two still minutes: the ceiling kept, target %u of %u", w.rate.target, ceil);
    for (i = 0; i < 2 * RATE_CEIL_MS / 200; i++) loss_step(&w, ceil / 5, 0);
    for (i = 0; i < 5; i++) loss_step(&w, ceil / 4, 0);
    CHECK(w.rate.target > ceil, "2 x RATE_CEIL_MS of sending near it: growing again, target %u of %u", w.rate.target, ceil);
    return g_fail != before;
}

/* A phone leaves Wi-Fi (8 ms) for 4G (50 ms): five seconds nothing is
 * acknowledged, then what was sent into the dead path is declared lost while
 * the new one delivers. That loss is no policer's: no cap, no ceiling (it was
 * 454 kbit/s for 15 s), the RTT minimum is the new path's (against 8 ms
 * every step read as queued) and the target before the outage is come back
 * to. A silence of two steps is no outage: loss after it caps as ever */
static int path_gone(void)
{
    anl_t w;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 1000000; w.net_sample_ts = 1;
    w.rx_srtt = 8; w.rate.rtt_min = w.rate.rtt_old = 8; w.min_rtt = 8;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 500000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    CHECK(w.rate.target >= 500000, "before the outage: target %u", w.rate.target);
    w.inflight_segs = 100;
    loss_step(&w, 0, 0);
    w.sent_wire += 50000; w.tx_payload += 50000;                /* sent into the dead path */
    for (i = 0; i < 24; i++) loss_step(&w, 0, 0);
    CHECK(w.rate.silent_ts != 0 && w.rate.pre_cut >= 500000 && WHYN(w, ANL_RATE_GONE) >= 18, "gone 5 s: silent since %u, the target kept %u, steps %u",
          w.rate.silent_ts, w.rate.pre_cut, WHYN(w, ANL_RATE_GONE));
    w.rx_srtt = 50;
    w.btl_bw = 2000;                                            /* the estimate restarted from the first sample */
    for (i = 0; i < 3; i++) { w.lost_bytes += 40000; loss_step(&w, 10000, 0); }
    CHECK(w.rate.ceil_ts == 0 && WHYN(w, ANL_RATE_CAP) == 0 && w.rate.lossy_steps == 0,
          "back, the outage's loss declared: no cap (%u), no ceiling, lossy steps %u", WHYN(w, ANL_RATE_CAP), w.rate.lossy_steps);
    CHECK(w.rate.rtt_min == 50, "the RTT minimum is the new path's: %u", w.rate.rtt_min);
    w.btl_bw = 1000000;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    CHECK(w.rate.target >= 500000 && WHYN(w, ANL_RATE_RESTORE) != 0, "a second on: back at the target before, %u", w.rate.target);
    CHECK(WHYN(w, ANL_RATE_QUEUE) == 0 && WHYN(w, ANL_RATE_NOEV) == 0, "no step read as queued: %u, %u", WHYN(w, ANL_RATE_QUEUE), WHYN(w, ANL_RATE_NOEV));
    for (i = 0; i < 10; i++) loss_step(&w, 50000, 0);
    loss_step(&w, 0, 0); loss_step(&w, 0, 0);                   /* a silence of two steps */
    for (i = 0; i < 6 && WHYN(w, ANL_RATE_CAP) == 0; i++) loss_step(&w, 25000, 25000);
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && w.rate.ceil_ts != 0, "half lost after 400 ms of silence: capped (%u), a ceiling", WHYN(w, ANL_RATE_CAP));
    return g_fail != before;
}

/* Into a path that is gone the application is told the floor (4 segments a
 * round trip), not the rate of the path before: an encoder following the
 * target sent 20 s of full-rate frames into the outage, and they met the
 * path's return stale. The target itself holds, and is told again with the
 * first delivery - or when the session moves to another path */
static uint32_t told_last;
static void told_cb(anl_t *w, uint32_t target, void *user) { (void)w; (void)user; told_last = target; }

static int path_silent(void)
{
    anl_t w;
    uint32_t floor = 4u * 1200 * 1000 / 40, target;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 1000000; w.net_sample_ts = 1;
    w.rx_srtt = 40; w.rate.rtt_min = w.rate.rtt_old = 40; w.min_rtt = 40;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 500000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    w.rate_cb = told_cb;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    target = w.rate.target;
    CHECK(target >= 500000 && rate_told(&w) == target, "before the outage: target %u, told %u", target, rate_told(&w));
    w.inflight_segs = 100;
    for (i = 0; i < 5; i++) loss_step(&w, 0, 0);                /* silent since the first of them: 0.8 s */
    CHECK(rate_told(&w) == w.rate.target, "silent 0.8 s, a lost tail may be: told %u", rate_told(&w));
    for (i = 0; i < 3; i++) loss_step(&w, 0, 0);                /* 1.4 s: over a round trip and a second */
    CHECK(rate_told(&w) == floor && told_last == floor && w.rate.target >= target,
          "silent 1.4 s: told %u (callback %u, floor %u), the target holds %u", rate_told(&w), told_last, floor, w.rate.target);
    for (i = 0; i < 200; i++) loss_step(&w, 0, 0);
    CHECK(rate_told(&w) == floor && w.rate.target >= target, "silent 41 s: told %u, target %u", rate_told(&w), w.rate.target);
    loss_step(&w, 50000, 0);
    CHECK(rate_told(&w) == w.rate.target && told_last == w.rate.target && w.rate.target >= target,
          "the first delivery: told %u (callback %u), target %u", rate_told(&w), told_last, w.rate.target);

    for (i = 0; i < 10; i++) loss_step(&w, 50000, 0);
    target = w.rate.target;
    for (i = 0; i < 8; i++) loss_step(&w, 0, 0);
    CHECK(rate_told(&w) == floor, "silent again: told %u", rate_told(&w));
    CHECK(anl_set_option(&w, ANL_OPT_PATH, 0) == 0 && rate_told(&w) == w.rate.target && w.rate.target >= target,
          "another path: told the target kept, %u (%u)", rate_told(&w), w.rate.target);
    return g_fail != before;
}

/* The session moves to another path (ANL_OPT_PATH: the application, when
 * the peer's datagrams come in on a relay for the direct path or the
 * reverse). The model starts over and with it what the target rate learned:
 * no ceiling, no target to come back to, not capacity short. The target
 * stays - of a path that ended in a stall, the target before it - until the
 * new path is measured, and is the model's then, up or down, not a quarter
 * a second from the old; the old path's flight declared lost on the new one
 * caps nothing. Measured: by samples the network limited, STARTUP over -
 * over a still desktop the restarted filter holds a control message's bytes
 * a round trip, and STARTUP's first sample is the restarted window's: the
 * target is not taken down to either, and up by what STARTUP finds */
static void path_before(anl_t *w, uint32_t target)
{
    int i;
    memset(w, 0, sizeof *w);
    QINIT(&w->slist);
    w->mss = 1200; w->btl_bw = 1000000; w->net_sample_ts = 1;
    w->rx_srtt = 8; w->rate.rtt_min = w->rate.rtt_old = 8; w->min_rtt = 8;
    w->current = w->rate.ts = w->rate.rtt_ts = 10000;
    w->rate.share = 256; w->rate.steps = 20; w->rate.target = target;
    ST_SET(w->rate.f, RATE_F_MEASURED | CS_F_SHORT);
    w->rate.pay_avg = w->rate.dlv_avg = target / 2;
    for (i = 0; i < 8; i++) w->rate.pay_hist[i] = target / 2;
    w->rate.ceil = target; w->rate.ceil_ms = RATE_CEIL_MS; w->rate.ceil_ts = ts_mark(w);
}

static int path_change(void)
{
    anl_t w;
    int i, before = g_fail;
    path_before(&w, 850000);                                    /* Wi-Fi, 6.8 Mbit/s; then a relay, 2 Mbit/s at 370 ms */
    CHECK(anl_set_option(&w, ANL_OPT_PATH, 0) == 0, "the option is taken");
    CHECK(w.btl_bw == 0 && w.rx_srtt == 0 && w.bbr_state == ANL_BBR_STARTUP && ST_ON(w.rate.f, RATE_F_KEPT),
          "the model starts over: bw %u, srtt %d", (unsigned)w.btl_bw, (int)w.rx_srtt);
    CHECK(w.rate.target == 850000 && w.rate.ceil_ts == 0 && w.rate.pre_cut == 0 && !ST_ON(w.rate.f, CS_F_SHORT) && w.rate.steps == 0,
          "the target stays (%u); no ceiling, nothing to come back to (%u), not capacity short", w.rate.target, w.rate.pre_cut);
    loss_step(&w, 0, 0);
    CHECK(w.rate.target == 850000, "not measured yet: target %u", w.rate.target);
    w.rx_srtt = 370; w.min_rtt = 370; w.btl_bw = 15000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET);
    loss_step(&w, 3000, 0);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "STARTUP's first sample (120 kbit/s): target %u", w.rate.target);
    w.btl_bw = 250000; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    for (i = 0; i < 3; i++) { w.lost_bytes += 60000; loss_step(&w, 20000, 0); }
    CHECK(w.rate.target < 250000 && w.rate.target > 125000, "measured: the target is the relay's model, %u", w.rate.target);
    CHECK(WHYN(w, ANL_RATE_CAP) == 0 && w.rate.ceil_ts == 0 && w.rate.pre_cut <= w.rate.target && WHYN(w, ANL_RATE_RESTORE) == 0,
          "the old flight's loss: no cap (%u), no ceiling, the Wi-Fi's target none to come back to (%u)", WHYN(w, ANL_RATE_CAP),
          w.rate.pre_cut);
    for (i = 0; i < 10; i++) loss_step(&w, 20000, 0);
    CHECK(w.rate.target < 250000 && w.rate.target > 125000 && WHYN(w, ANL_RATE_RESTORE) == 0 && w.rate.pre_cut == 0 && w.rate.restore_ts == 0,
          "... nor after the change's first second: target %u, %u steps back, noted %u", w.rate.target, WHYN(w, ANL_RATE_RESTORE),
          w.rate.pre_cut);
    path_before(&w, 55000);                                     /* the relay at 0.44 Mbit/s; then the direct path, 20 Mbit/s */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 25; w.min_rtt = 25; w.btl_bw = 300000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET);
    loss_step(&w, 20000, 0);
    CHECK(w.rate.target > 250000 && ST_ON(w.rate.f, RATE_F_KEPT), "STARTUP's first sample above it: up with it, %u", w.rate.target);
    w.btl_bw = 2500000; w.app_limited = 1;
    loss_step(&w, 20000, 0);
    CHECK(w.rate.target > 1250000, "... and with what STARTUP finds, a step on, whatever the application sends: %u", w.rate.target);
    ST_SET(w.bbr_f, BBR_F_FULL_BW);
    loss_step(&w, 20000, 0);
    CHECK(w.rate.target > 1250000 && !ST_ON(w.rate.f, RATE_F_KEPT), "measured: the target is the direct path's model, %u", w.rate.target);
    path_before(&w, 850000);                                    /* Wi-Fi; then another Wi-Fi path, the desktop still */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 15; w.min_rtt = 15; w.btl_bw = 34000; w.net_sample_ts = 1;      /* small samples: 269 kbit/s */
    w.app_limited = 1;
    for (i = 0; i < 10; i++) loss_step(&w, 400, 0);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "small samples only: the target stays, %u", w.rate.target);
    {
        rate_step s;
        memset(&s, 0, sizeof s);
        s.from = w.rate.target;
        w.rate.restore_ts = 0;
        rate_note_cut(&w, &s);
        CHECK(w.rate.pre_cut == 850000, "a cut now: the kept target is the one to come back to (%u)", w.rate.pre_cut);
    }
    w.app_limited = 0;
    w.btl_bw = 6000000; ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);       /* the next key frame measures it */
    loss_step(&w, 100000, 0);
    CHECK(w.rate.target > 3000000 && !ST_ON(w.rate.f, RATE_F_KEPT), "measured: the target is the model's, %u", w.rate.target);
    CHECK(w.rate.pre_cut == 0, "... and the kept one none to come back to any more (%u)", w.rate.pre_cut);
    /* a Wi-Fi that faded out, 49.8 Mbit/s cut to 197 kbit/s over its last 8 s; then a relay, then 4G, the desktop still */
    path_before(&w, 24600);
    w.rate.pre_cut = 6225000; w.rate.pre_cut_ts = ts_mark(&w);
    w.current += 8000; w.rate.ts = w.current;
    anl_set_option(&w, ANL_OPT_PATH, 0);
    CHECK(w.rate.target == 6225000 && w.rate.pre_cut == 0 && ST_ON(w.rate.f, RATE_F_KEPT),
          "a path that ended in a stall: the target before it is the one kept, %u", w.rate.target);
    w.rx_srtt = 390; w.min_rtt = 390; w.btl_bw = 34000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) loss_step(&w, 400, 0);
    anl_set_option(&w, ANL_OPT_PATH, 0);                        /* the relay for 3 s, nothing measured on it */
    w.rx_srtt = 55; w.min_rtt = 55; w.btl_bw = 120000; w.net_sample_ts = 1;
    for (i = 0; i < 50; i++) loss_step(&w, 400, 0);
    CHECK(w.rate.target == 6225000, "... over the relay and 10 s of a still desktop on the next path: %u", w.rate.target);
    path_before(&w, 24600);                                     /* the stall 40 s back: its target is no longer kept */
    w.rate.pre_cut = 6225000; w.rate.pre_cut_ts = ts_mark(&w);
    w.current += 40000; w.rate.ts = w.current;
    anl_set_option(&w, ANL_OPT_PATH, 0);
    CHECK(w.rate.target == 24600, "a stall long over: the target stays, %u", w.rate.target);
    return g_fail != before;
}

/* A one-second stall on a short path (srtt 140 over 3 ms, queued rounds over
 * 500 ms): the target halves a step, not more, for the round trip the cut
 * drains the queue in; for as long again it is what the queue was delivered
 * at, less the margin (here the path went on delivering: 400 kB/s), and the
 * queue still there after that is cut for again. Once the stall is over (no
 * queue, no evidence) the target doubles a step back to where it was, even
 * while the desktop stands still and the estimate is low. A second stall
 * soon after coming back gets no second restore */
static int stall_restore(void)
{
    anl_t w;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 140; w.rate.rtt_min = w.rate.rtt_old = 3; w.min_rtt = 3;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 480000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 400000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
    w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 240000 && w.rate.drain_rtt == 140, "stall: half a step, target %u (the cut's round trip %u)", w.rate.target,
          w.rate.drain_rtt);
    w.qsig_ts = (w.current + 200) | 1;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 360000 && rate_queue_dlv(&w) == 400000, "the round trip after the cut's: what the queue was delivered at (%u) less the margin, target %u",
          rate_queue_dlv(&w), w.rate.target);
    w.qsig_ts = (w.current + 200) | 1;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 180000, "the queue there after it: half a step again, target %u", w.rate.target);
    /* over: srtt back to 5 ms, the estimate pulled down, a still desktop */
    w.rx_srtt = 5; w.qsig_rounds = 0; w.btl_bw = 100000;
    w.rate.pay_avg = w.rate.dlv_avg = 2000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000;
    w.app_limited = 1;
    jitter_step(&w, 400);
    CHECK(w.rate.target == 360000, "over: doubling back, target %u", w.rate.target);
    jitter_step(&w, 400);
    CHECK(w.rate.target == 480000 && w.rate.pre_cut == 0, "back where it was: target %u", w.rate.target);
    /* a stall again 1 s later: cut, but no second restore */
    w.current += 1000; w.rate.ts = w.current;
    w.rx_srtt = 140; w.btl_bw = 6000000;
    w.rate.pay_avg = w.rate.dlv_avg = 400000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
    w.app_limited = 0;
    w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 240000 && w.rate.pre_cut == 0, "a stall again: target %u, restore to %u", w.rate.target, w.rate.pre_cut);
    return g_fail != before;
}

/* A stall after a path change is come back from as any other (2026-12-08: a
 * phone on 4G after its Wi-Fi, slow for 3 s, the desktop still after - the
 * target at the floor until the picture moved, 40 s).
 * - Under an encoder that sends less than the path takes STARTUP does not
 *   end and the target stays the kept one: that one is come back to. The
 *   target noted over the change's first second (rate_gone's window) and
 *   dropped unused starts no gap.
 * - A path found (the model's target): a stall in its first 10 s is noted
 *   too - the gap after the old path's last return ended with that path.
 * - A path found during the stall: the model is the one to come back to.
 * - A loss ceiling is the path's own measure: the kept target is none to
 *   come back to over it */
static void stall_steps(anl_t *w, int n)
{
    w->rx_srtt = 600; w->app_limited = 0;
    w->qsig_rounds = 5; w->qsig_first = ((w->current + 200) | 1) - 600;
    while (n-- > 0) {
        w->qsig_ts = (w->current + 200) | 1;
        jitter_step(w, 20000);
    }
}

static void still_steps(anl_t *w, int n)
{
    int i;
    w->rx_srtt = 52; w->qsig_rounds = 0; w->app_limited = 1;
    w->rate.pay_avg = w->rate.dlv_avg = 2000;
    for (i = 0; i < 8; i++) w->rate.pay_hist[i] = 2000;
    ST_CLR(w->rate.f, CS_F_SHORT);
    while (n-- > 0) jitter_step(w, 400);
}

static int path_stall(void)
{
    anl_t w;
    int i, before = g_fail;
    path_before(&w, 850000);                                    /* Wi-Fi, 6.8 Mbit/s; then 4G under a 3.8 Mbit/s encoder */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 50; w.min_rtt = 50; w.btl_bw = 600000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "app-limited samples only: the kept target stays, %u", w.rate.target);
    CHECK(w.rate.pre_cut == 0 && w.rate.restore_ts == 0, "what the first second noted is dropped (%u), no gap started (%u)",
          w.rate.pre_cut, w.rate.restore_ts);
    stall_steps(&w, 3);
    CHECK(w.rate.target == 106250 && w.rate.pre_cut == 850000, "a stall: three half steps to %u, back to %u", w.rate.target, w.rate.pre_cut);
    still_steps(&w, 3);
    CHECK(w.rate.target == 850000 && w.rate.pre_cut == 0 && WHYN(w, ANL_RATE_RESTORE) == 3,
          "over, the desktop still: back to the kept target in three steps, %u", w.rate.target);
    CHECK(w.rate.restore_ts != 0, "the target came back: the gap starts");
    stall_steps(&w, 1);
    CHECK(w.rate.target == 425000 && w.rate.pre_cut == 0, "a stall again within it: the path is slower, nothing noted (%u)", w.rate.pre_cut);

    path_before(&w, 850000);                                    /* ... 4G found at 3.4 Mbit/s, slow 6 s after the change */
    w.rate.restore_ts = ts_mark(&w);                            /* (the Wi-Fi's last return: its gap ends with it) */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 50; w.min_rtt = 50; w.btl_bw = 472000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);
    for (i = 0; i < 30; i++) jitter_step(&w, 95000);
    CHECK(w.rate.target == 424800 && !ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.pre_cut == 0, "found: the model's target, %u", w.rate.target);
    stall_steps(&w, 3);
    CHECK(w.rate.target < 110000 && w.rate.pre_cut == 424800, "a stall 6 s after the change: to %u, back to %u", w.rate.target, w.rate.pre_cut);
    w.btl_bw = 40000;                                           /* (the estimate is the stall's) */
    still_steps(&w, 3);
    CHECK(w.rate.target == 424800 && w.rate.pre_cut == 0, "over, the desktop still: back to %u", w.rate.target);

    path_before(&w, 850000);                                    /* ... 4G not found yet when the stall starts */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 50; w.min_rtt = 50; w.btl_bw = 472000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    stall_steps(&w, 1);
    CHECK(w.rate.target == 425000 && w.rate.pre_cut == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "a stall: half a step to %u, back to %u",
          w.rate.target, w.rate.pre_cut);
    ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);            /* its backlog makes the samples the network's: STARTUP ends */
    stall_steps(&w, 2);
    CHECK(!ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.target < 110000 && w.rate.pre_cut == 424800,
          "found in the stall: to what it delivers (%u), back to the model (%u), not the kept target", w.rate.target, w.rate.pre_cut);
    still_steps(&w, 4);
    CHECK(w.rate.target == 424800 && w.rate.pre_cut == 0, "over, the desktop still: back to %u", w.rate.target);

    path_before(&w, 6000000);                                   /* ... a relay behind a policer, the Wi-Fi's 48 Mbit/s kept */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 220; w.min_rtt = 220; w.btl_bw = 600000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    stall_steps(&w, 1);
    CHECK(w.rate.pre_cut == 6000000 && ST_ON(w.rate.f, RATE_F_KEPT), "a queue's cut: the kept target noted (%u)", w.rate.pre_cut);
    for (i = 0; i < 6 && !WHYN(w, ANL_RATE_CAP); i++) {         /* three quarters lost, the queue standing */
        w.qsig_ts = (w.current + 200) | 1;
        loss_step(&w, 20000, 60000);
    }
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.ceil < 750000 && w.rate.pre_cut == 0,
          "heavy loss: the path's ceiling (%u, step %d), and the kept target none to come back to over it (%u)", w.rate.ceil, i,
          w.rate.pre_cut);
    return g_fail != before;
}

/* Paths by kind (the application keeps what each kind was left with). A
 * relay behind a policer is no direct path: what the direct path is left
 * with - in a stall, the target before it - is not what the relay starts
 * with the second time, and the reverse (2026-12-08: the Wi-Fi's 35 Mbit/s
 * into a 1..2.6 Mbit/s relay each time a phone went out) */
static int path_start(void)
{
    anl_t w;
    int i, v = -1, before = g_fail;
    path_before(&w, 850000);                                    /* Wi-Fi, measured */
    CHECK(anl_get_option(&w, ANL_OPT_PATH, &v) == ANL_OK && v == 850000, "a measured path is left with its target (%d)", v);
    stall_steps(&w, 3);
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target < 110000 && v == 850000, "... in a stall, with the one before it (%d, target %u)", v, w.rate.target);
    anl_set_option(&w, ANL_OPT_PATH, 0);                        /* the relay, the first time */
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT) && v == 0,
          "no start given: the old path's target stays (%u), and is nothing the new one has shown (%d)", w.rate.target, v);
    w.rx_srtt = 220; w.min_rtt = 220; w.btl_bw = 600000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    stall_steps(&w, 2);
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target == 212500 && v == 212500 && w.rate.pre_cut == 850000,
          "cut on the relay: it is left with the cut target (%d), not the kept one it would come back to (%u)", v, w.rate.pre_cut);
    anl_set_option(&w, ANL_OPT_PATH, 850000);                   /* Wi-Fi again: what it was left with */
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.pre_cut == 0 && v == 0, "the start given: %u", w.rate.target);
    anl_set_option(&w, ANL_OPT_PATH, 212500);                   /* ... and the relay again: its own */
    CHECK(w.rate.target == 212500, "the relay the second time starts with what it was left with, %u", w.rate.target);
    CHECK(anl_set_option(&w, ANL_OPT_PATH, -1) == ANL_EINVAL && w.rate.target == 212500, "a negative start is refused");
    /* a path that is gone (nothing acknowledged for a round trip and a
     * second) is left with the target noted before, or with nothing: what
     * the cuts made of it is not the path's (2026-12-09: 57 kbit/s) */
    path_before(&w, 850000);
    w.rate.target = 7000; w.rate.silent_ts = (w.current - 5000) | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 0, "gone, nothing noted: left with nothing (%d)", v);
    w.rate.pre_cut = 850000; w.rate.pre_cut_ts = w.current | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 850000, "gone, the target before noted: that one (%d)", v);
    w.rate.pre_cut = 0; w.rate.silent_ts = (w.current - 500) | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 7000, "silent for less than that: its target (%d)", v);
    w.rate.kept = 850000; ST_SET(w.rate.f, RATE_F_KEPT); w.rate.silent_ts = (w.current - 5000) | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 0, "gone, the kept target cut: nothing (%d)", v);
    return g_fail != before;
}

/* The path gone for a minute (a phone in a dead spot): the stall's cut
 * target is kept while nothing is delivered, and once the path is back
 * (no queue, no evidence, bytes delivered) the target doubles a step back
 * to it - steps that delivered still age it out after RATE_RESTORE_MS */
static int outage_restore(void)
{
    anl_t w;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 140; w.rate.rtt_min = w.rate.rtt_old = 3; w.min_rtt = 3;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 480000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 400000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
    w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 240000 && w.rate.pre_cut == 480000, "stall: cut, back to %u", w.rate.pre_cut);
    /* 60 s of nothing: no bytes sent or delivered */
    w.qsig_rounds = 0; w.rx_srtt = 250;
    w.rate.pay_avg = w.rate.dlv_avg = 0;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 0;
    w.app_limited = 1;
    for (i = 0; i < 300; i++) {
        w.current += 200;
        rate_update(&w);
    }
    CHECK(w.rate.target <= 240000, "nothing delivered: no restore yet, target %u", w.rate.target);
    CHECK(w.rate.pre_cut == 480000, "a minute without delivery: the target to come back to kept (%u)", w.rate.pre_cut);
    /* back: srtt 20 ms, a still desktop */
    w.rx_srtt = 20; w.rate.rtt_min = w.rate.rtt_old = 6; w.min_rtt = 6; w.app_limited = 1;
    w.rate.pay_avg = w.rate.dlv_avg = 2000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000;
    for (i = 0; i < 4 && w.rate.target < 480000; i++) jitter_step(&w, 400);
    CHECK(w.rate.target == 480000 && w.rate.pre_cut == 0, "path back: target %u in %d steps", w.rate.target, i);
    /* a stall's target with steps that delivered: forgotten after RATE_RESTORE_MS */
    w.rate.pre_cut = 480000; w.rate.pre_cut_ts = w.current - RATE_RESTORE_MS;
    jitter_step(&w, 400);
    CHECK(w.rate.pre_cut == 0, "delivering: forgotten after RATE_RESTORE_MS (%u)", w.rate.pre_cut);
    return g_fail != before;
}

/* The bottleneck gets slower under a queue of ours (3 Mbit/s to 1): frames
 * expire in the queue and their ACKs count for nothing, the model stays at
 * the old link, and by it the receiver's report - 100 kB/s arriving all the
 * while - counts for nothing either. What the queue is delivered at is kept:
 * no cut is taken from less, nor does the cap at what the ACKs say go under
 * it; the cuts go on for the round trip the first was measured over, and
 * for as long again the target is that delivery less the margin, before the
 * queue is looked at again. With the queue gone the target is back at it,
 * less the margin, doubling a step - in the capacity-short state as well,
 * with no target noted to come back to (a return within the 10 s before).
 * A target that was noted is the one come back to (stall_restore: its queue
 * was delivered at 400 kB/s, the target returns to 480). Behind a queue
 * without evidence that it is ours nothing is kept */
static void report_step(anl_t *w, uint32_t sent, uint32_t acked, uint32_t arrived)
{
    w->current += 200;
    w->sent_wire += sent; w->tx_payload += sent;
    w->delivered += acked; w->rate.delivered_pay += acked;
    w->prx_at = w->current; w->prx_ms += 200; w->prx_bytes += arrived;
    rate_update(w);
}

static int queue_delivery(void)
{
    anl_t w;
    uint32_t low;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 375000; w.net_sample_ts = 1;
    w.rx_srtt = 60; w.rate.rtt_min = w.rate.rtt_old = 60; w.min_rtt = 60;
    w.current = w.prx_at = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 300000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    ST_SET(w.in_f, IN_F_PRX);
    w.rate.pay_avg = w.rate.dlv_avg = 300000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 300000;
    w.rate.restore_ts = w.current | 1;                          /* a return just before: the cut notes no target */
    report_step(&w, 60000, 60000, 60000);
    report_step(&w, 60000, 60000, 60000);
    CHECK(w.rate.target >= 300000 && w.rate.q_ts == 0, "before: target %u", w.rate.target);
    /* the link at a third: srtt 480 ms, the sender's backlog, 20 kB a step
       arriving (100 kB/s), nothing acknowledged that counts */
    w.rx_srtt = 480;
    ST_SET(w.out_f, OUT_F_WAITING); w.rate.backlog = 1;
    for (i = 0; i < 3; i++) report_step(&w, 30000, 0, 20000);
    CHECK(rate_queue_dlv(&w) == 100000, "the queue's delivery by the receiver's report: %u", rate_queue_dlv(&w));
    CHECK(w.rate.target == 41343 && w.rate.pre_cut == 0 && w.rate.drain_rtt == 480, "3 steps, the cut's round trip (%u ms): half a step at most, target %u",
          w.rate.drain_rtt, w.rate.target);
    for (i = 0; i < 2; i++) report_step(&w, 30000, 0, 20000);
    CHECK(w.rate.target == 90000, "the round trip after it: that delivery less the margin, target %u", w.rate.target);
    report_step(&w, 30000, 0, 20000);
    CHECK(w.rate.target == 45000, "the queue there after it: cut again, half a step, target %u", w.rate.target);
    for (i = 0; i < 2; i++) report_step(&w, 30000, 0, 20000);
    CHECK(w.rate.target == 22500, "... down to the cut from that delivery, target %u", w.rate.target);
    for (i = 0; i < 4; i++) report_step(&w, 30000, 0, 20000);
    low = w.rate.target;
    CHECK(rate_queue_dlv(&w) == 100000 && low == 22500 && ST_ON(w.rate.f, CS_F_SHORT),
          "12 steps: kept (%u), no cap by the ACKs under it, target %u, capacity short %d", rate_queue_dlv(&w), low, (int)ST_ON(w.rate.f, CS_F_SHORT));
    /* the queue gone, the state not yet */
    w.rx_srtt = 70;
    ST_CLR(w.out_f, OUT_F_WAITING);
    report_step(&w, low / 5, low / 5, low / 5);
    CHECK(w.rate.target == 2 * low && w.rate.pre_cut == 90000 && w.rate.pre_dlv, "the queue gone: target %u on the way to %u",
          w.rate.target, w.rate.pre_cut);
    for (i = 1; i < 4 && w.rate.target < 90000; i++) report_step(&w, w.rate.target / 5, w.rate.target / 5, w.rate.target / 5);
    CHECK(w.rate.target == 90000 && w.rate.pre_cut == 0 && i <= 3 && ST_ON(w.rate.f, CS_F_SHORT),
          "back at what the queue was delivered at less the margin in %d steps, target %u (capacity short %d)",
          i, w.rate.target, (int)ST_ON(w.rate.f, CS_F_SHORT));
    /* a queue without evidence (a radio's delay; 2 s on, no longer behind the return): held, nothing kept */
    w.current += 2000; w.rate.ts = w.prx_at = w.current;
    ST_CLR(w.rate.f, CS_F_SHORT);
    w.rate.short_steps = 0;
    w.rate.pay_avg = w.rate.dlv_avg = 90000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 90000;
    w.rx_srtt = 480;
    low = w.rate.target;
    for (i = 0; i < 3; i++) report_step(&w, 18000, 18000, 18000);
    CHECK(w.rate.target == low && w.rate.q_ts == 0, "a queue without evidence: target %u, nothing kept (%u)", w.rate.target, w.rate.q_ts);
    w.rx_srtt = 70;
    report_step(&w, 18000, 18000, 18000);
    CHECK(w.rate.pre_cut == 0, "... and nothing to come back to (%u)", w.rate.pre_cut);
    return g_fail != before;
}

/* Stepping back up to the target before a stall (2026-12-13):
 * - a queue behind the step is the step's, under an application that sends:
 *   cut at once, no backlog or queued rounds waited for. Over a still
 *   desktop the step sent nothing more: held, as any queue without evidence;
 * - the cap at what is delivered counts what a queue of ours was delivered
 *   at: heavy loss under such a queue sets no ceiling under it;
 * - a queue during a return to what an earlier queue was delivered at: the
 *   return is to the later one's */
static int queue_return(void)
{
    anl_t w;
    rate_step s;
    uint32_t ev;
    int i, k, before = g_fail;
    for (k = 0; k < 2; k++) {                                   /* 0: the application sends what it is told; 1: a still desktop */
        memset(&w, 0, sizeof w);
        QINIT(&w.slist);
        w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
        w.rx_srtt = 200; w.rate.rtt_min = w.rate.rtt_old = 60; w.min_rtt = 60;
        w.current = w.rate.ts = w.rate.rtt_ts = 10000;
        w.rate.share = 256; w.rate.steps = 20; w.rate.target = 480000;
        ST_SET(w.rate.f, RATE_F_MEASURED);
        w.rate.pay_avg = w.rate.dlv_avg = 400000;
        for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
        w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
        jitter_step(&w, 80000);
        CHECK(w.rate.target == 240000 && w.rate.pre_cut == 480000, "%d a stall: target %u, to come back to %u", k, w.rate.target, w.rate.pre_cut);
        w.qsig_rounds = 0;
        if (k) {
            w.app_limited = 1; w.btl_bw = 100000;
            w.rate.pay_avg = w.rate.dlv_avg = 2000;
            for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000;
        }
        w.rx_srtt = 60;
        jitter_step(&w, k ? 400 : 48000);
        CHECK(w.rate.target == 480000 && w.rate.pre_cut == 0, "%d over: back, target %u", k, w.rate.target);
        w.rx_srtt = 200;                                        /* a queue behind the step: no backlog, no rounds */
        ev = WHYN(w, ANL_RATE_EV_ROUNDS);
        jitter_step(&w, k ? 400 : 96000);
        if (k == 0)
            CHECK(w.rate.target == 240000 && WHYN(w, ANL_RATE_EV_ROUNDS) == ev + 1 && w.rate.pre_cut == 0,
                  "a queue behind the step, the application sending: cut, target %u (nothing noted: %u)", w.rate.target, w.rate.pre_cut);
        else
            CHECK(w.rate.target == 480000 && WHYN(w, ANL_RATE_NOEV) != 0, "a queue behind the step over a still desktop: held, target %u", w.rate.target);
    }
    /* the cap: a quarter lost on two steps under a queue delivered at 100 kB/s, the ACKs' average at 20 */
    for (k = 0; k < 2; k++) {
        memset(&w, 0, sizeof w); memset(&s, 0, sizeof s);
        w.mss = 1200; w.rx_srtt = 200; w.current = 10000;
        w.rate.share = 256; w.rate.dlv_avg = 20000; w.rate.lossy_steps = 2;
        w.rate.q_dlv = 100000; w.rate.q_ts = k ? 0 : ts_mark(&w);
        s.dt = 200; s.queued = 1; s.last = 80000; s.floor = 6000; s.dlv_rate = 20000;
        i = (int)rate_cap(&w, &s, 80000);
        if (k == 0) CHECK(i == 80000 && w.rate.ceil_ts == 0, "loss under a queue delivered at 100 kB/s: no ceiling under it, target %d", i);
        else CHECK(i == 18000 && w.rate.ceil == 18000, "no queue of ours: the ceiling at what is delivered, target %d (%u)", i, w.rate.ceil);
    }
    /* the queue gone, a return still on its way: what this queue was delivered at takes the place of what an earlier
       one was (the link went on getting slower) - not of a target from before a stall */
    for (k = 0; k < 2; k++) {
        memset(&w, 0, sizeof w); memset(&s, 0, sizeof s);
        w.mss = 1200; w.rx_srtt = 60; w.current = 10000;
        w.rate.share = 256;
        w.rate.pre_cut = 285000; w.rate.pre_cut_ts = ts_mark(&w); w.rate.pre_dlv = k == 0;
        w.rate.q_dlv = 100000; w.rate.q_ts = ts_mark(&w);
        s.dt = 200; s.last = 30000; s.floor = 6000; s.dlv_rate = 30000;
        i = (int)rate_restore(&w, &s, 30000);
        if (k == 0) CHECK(i == 60000 && w.rate.pre_cut == 90000 && w.rate.pre_dlv, "a second queue's delivery: come back to %u (step to %d)", w.rate.pre_cut, i);
        else CHECK(i == 60000 && w.rate.pre_cut == 285000 && !w.rate.pre_dlv, "the target before a stall stays: %u (step to %d)", w.rate.pre_cut, i);
    }
    return g_fail != before;
}

/* Back from a silence into the capacity-short state it left (what was sent
 * into the dead path against nothing delivered): the application stays told
 * the floor while that state lasts and the outage's loss shows - a round
 * trip and a second at most - and is told the target then; the state sends
 * no parity, and a key frame at the full rate met the path's loss with none.
 * The parity gates open with the state's end, without the hold that follows
 * a bottleneck's */
static int outage_short(void)
{
    static anl_t w;
    static anl_stream st;
    static stream_fec fc;
    uint32_t floor = 4u * 1200 * 1000 / 40, target;
    int i, before = g_fail;
    memset(&w, 0, sizeof w); memset(&st, 0, sizeof st); memset(&fc, 0, sizeof fc);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 1000000; w.net_sample_ts = 1;
    w.rx_srtt = 40; w.rate.rtt_min = w.rate.rtt_old = 40; w.min_rtt = 40;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 500000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    w.rate_cb = told_cb;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    target = w.rate.target;
    w.inflight_segs = 100;
    for (i = 0; i < 8; i++) loss_step(&w, 0, 0);                /* silent 1.6 s */
    CHECK(rate_told(&w) == floor, "silent: told %u", rate_told(&w));
    /* no state left: the target with the first delivery (path_silent) */
    loss_step(&w, 50000, 0);
    CHECK(rate_told(&w) == w.rate.target && w.rate.out_ts == 0, "back, not capacity short: told %u", rate_told(&w));
    /* silent again, the state left */
    for (i = 0; i < 8; i++) loss_step(&w, 0, 0);
    ST_SET(w.rate.f, CS_F_SHORT); w.rate.cs_ts = ts_mark(&w);
    loss_step(&w, 50000, 0);
    CHECK(ST_ON(w.rate.f, CS_F_SHORT) && w.rate.out_ts != 0 && rate_told(&w) == floor && told_last == floor && w.rate.target >= target,
          "back into the capacity-short state: told %u (callback %u, floor %u), target %u", rate_told(&w), told_last, floor, w.rate.target);
    loss_step(&w, 50000, 0);
    CHECK(rate_told(&w) == floor, "... while it lasts: told %u", rate_told(&w));
    /* the gates: a small frame's repair takes longer than its deadline, loss seen of late */
    st.fc = &fc; st.mss = 1200;
    fc.fec_deadline = 20; fc.fec_frame_avg = 160;
    w.fec_loss_ts = ts_mark(&w);
    fec_gate_update(&w, &st);
    CHECK(!ST_ON(fc.tx_f, FCT_GATE), "capacity short: the gate stays closed");
    ST_CLR(w.rate.f, CS_F_SHORT); w.rate.cs_ts = ts_mark(&w);   /* the state ends */
    fec_gate_update(&w, &st);
    CHECK(ST_ON(fc.tx_f, FCT_GATE), "the state an outage left ends: the gate opens at once");
    loss_step(&w, 50000, 0);
    CHECK(rate_told(&w) == w.rate.target && told_last == w.rate.target && w.rate.target >= target,
          "... and the target is told: %u (callback %u)", rate_told(&w), told_last);
    /* a bottleneck's state ends (no outage): the hold */
    ST_CLR(fc.tx_f, FCT_GATE | FCT_GATE_WAS); fc.fec_gate_ts = 0;
    for (i = 0; i < 10; i++) loss_step(&w, 50000, 0);           /* 2 s on: the outage's window over */
    w.fec_loss_ts = ts_mark(&w);
    w.rate.cs_ts = ts_mark(&w);
    fec_gate_update(&w, &st);
    CHECK(w.rate.out_ts == 0 && !ST_ON(fc.tx_f, FCT_GATE), "another capacity-short state ends: the gate holds (%u)", w.rate.out_ts);
    /* the state outlasts the window: the target is told */
    for (i = 0; i < 8; i++) loss_step(&w, 0, 0);
    ST_SET(w.rate.f, CS_F_SHORT); w.rate.cs_ts = ts_mark(&w);
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    CHECK(ST_ON(w.rate.f, CS_F_SHORT) && rate_told(&w) == floor, "back 1 s, the state on: told %u", rate_told(&w));
    for (i = 0; i < 2; i++) loss_step(&w, 50000, 0);
    CHECK(ST_ON(w.rate.f, CS_F_SHORT) && rate_told(&w) == w.rate.target, "a round trip and a second after the return: told %u (target %u)",
          rate_told(&w), w.rate.target);
    return g_fail != before;
}

/* qsig_rounds (bbr_round_end): loaded rounds whose smallest RTT stood above
 * the model's, in a row. A light round between two such rounds clears the
 * count (a doze before and after); two loaded queued rounds 800 ms apart on
 * a 400 ms path with srtt 800 ms still count together, not after a pause */
static void queued_round(anl_t *w, uint32_t gap, uint32_t bytes, uint32_t rtt)
{
    w->current += gap;
    w->round_min_rtt = rtt;
    w->delivered += bytes;
    w->sent_wire += bytes;
    bbr_round_end(w, 0);
}

static int queue_rounds(void)
{
    static anl_t w;
    int before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = w.avg_seg = 1200; w.min_rtt = 400; w.rx_srtt = 800;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 100000; w.net_sample_ts = 1;
    w.current = w.round_ts = 100000;
    queued_round(&w, 800, 40000, 800);
    CHECK(w.qsig_rounds == 1, "a queued round: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 800);
    CHECK(w.qsig_rounds == 2 && rate_queue_lasting(&w, 2), "two, 800 ms apart: %u", w.qsig_rounds);
    queued_round(&w, 800, 1000, 800);
    CHECK(w.qsig_rounds == 0, "a light round: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 800);
    CHECK(w.qsig_rounds == 1, "after the light one: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 450);
    CHECK(w.qsig_rounds == 0, "a round near the minimum: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 800);
    queued_round(&w, 5000, 40000, 800);
    CHECK(w.qsig_rounds == 1, "after a pause: %u", w.qsig_rounds);
    w.current += 5000;
    CHECK(!rate_queue_lasting(&w, 1), "expired");
    return g_fail != before;
}

/* A long path slowing down under a loaded sender (400 ms, srtt 800 ms): no
 * evidence at first; two loaded rounds whose smallest RTT stood high
 * (bbr_round_end) make it, and the next step takes the queue's share. When
 * the ACKs pause past the rounds' lifetime the evidence is gone: held again */
static int queue_evidence_cut(void)
{
    static anl_t w;
    int i, before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = w.avg_seg = 1200; w.min_rtt = 400; w.rx_srtt = 800;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 300000; w.net_sample_ts = 1;
    w.current = w.round_ts = w.rate.ts = w.rate.rtt_ts = 100000;
    w.rate.rtt_min = w.rate.rtt_old = 400;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 200000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 200000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 200000;
    jitter_step(&w, 40000);
    CHECK(w.rate.target == 200000, "no evidence: target %u", w.rate.target);
    /* two loaded rounds 30 ms apart (a short path's frames, a doze): no evidence */
    queued_round(&w, 30, 40000, 800);
    queued_round(&w, 30, 40000, 800);
    w.rate.ts = w.current;
    w.rate.deliv0 = w.delivered;                /* the step's own delivery comes below */
    w.rate.wire0 = w.sent_wire;
    jitter_step(&w, 40000);
    CHECK(w.rate.target == 200000, "two queued rounds 30 ms apart: target %u", w.rate.target);
    /* ... and on over 500 ms: evidence */
    queued_round(&w, 300, 40000, 800);
    queued_round(&w, 300, 40000, 800);
    w.rate.ts = w.current;
    w.rate.deliv0 = w.delivered;
    w.rate.wire0 = w.sent_wire;
    CHECK(rate_queue_lasting(&w, 2), "two loaded queued rounds: %u", w.qsig_rounds);
    w.rate.target = 200000;
    jitter_step(&w, 40000);
    CHECK(w.rate.target >= 80000 && w.rate.target <= 100000, "queued rounds over 500 ms: target %u", w.rate.target);
    /* ACKs pause past the lifetime (2 x 800 ms): the evidence expires */
    w.rate.target = 200000;
    w.current += 2000;
    w.rate.ts = w.current;
    jitter_step(&w, 40000);
    CHECK(w.rate.target == 200000, "evidence expired: target %u", w.rate.target);
    return g_fail != before;
}

/* A still desktop's control messages, one small packet a round trip and not
   marked app-limited: they sent and delivered under BBR's smallest window,
   so they do not age the estimate's peak out, nor app-limited
   ones behind a dozing radio's "queue"; a busy sender's rounds, a policer's
   (whole frames delivered at its rate) and frames behind a standing queue
   still do - and small ones too while data waits in a send queue (a slow
   link's frames, held by the pacing) */
static int sample_rounds_held(uint32_t bytes, int32_t rtt, int app, int waiting)
{
    static anl_t w;
    bbr_sample rs;
    int k, i;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = w.avg_seg = 1200; w.min_rtt = 6; w.rx_srtt = rtt;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 5000000;
    for (i = 0; i < BBR_BW_ROUNDS; i++) w.bw_round[i] = 5000000;
    w.current = 100000; w.net_sample_ts = 1;
    for (k = 0; k < 6 * BBR_BW_ROUNDS; k++) {    /* bytes sent at once, acknowledged a round trip later */
        memset(&rs, 0, sizeof rs);
        rs.valid = 1; rs.app_limited = app;
        rs.prior_delivered = w.delivered;
        rs.prior_ts = rs.send_ts = rs.first_sent = w.current;
        rs.sent = bytes;
        /* a round every other ACK: the second sees the round's RTT samples */
        w.next_round_delivered = k % 2 ? w.delivered + 1000000 : w.delivered;
        w.current += (uint32_t)rtt;
        w.delivered += bytes; w.delivered_ts = w.current;
        w.last_rtt = w.round_min_rtt = rtt;
        ST_PUT(w.out_f, OUT_F_WAITING, waiting);
        bbr_on_ack(&w, &rs);
    }
    return (int)(w.btl_bw / 1000);
}

static int sample_rounds(uint32_t bytes, int32_t rtt, int app)
{
    return sample_rounds_held(bytes, rtt, app, 0);
}

static int small_samples(void)
{
    int before = g_fail, kept, aged;
    kept = sample_rounds(300, 40, 0);           /* a control message a round trip: 60 kbit/s */
    CHECK(kept == 5000, "small samples: estimate %d kB/s", kept);
    kept = sample_rounds(300, 300, 1);          /* app-limited behind a dozing radio's "queue" (6 ms path) */
    CHECK(kept == 5000, "small queued samples: estimate %d kB/s", kept);
    aged = sample_rounds_held(300, 40, 0, 1);   /* the same 300 B with data waiting behind the pacing: a slow link */
    CHECK(aged < 100, "small samples of a held sender: estimate %d kB/s", aged);
    aged = sample_rounds(60000, 40, 0);         /* 60 kB a round trip: 12 Mbit/s */
    CHECK(aged > 1000 && aged < 2000, "busy sender: estimate %d kB/s", aged);
    aged = sample_rounds(60000, 300, 1);        /* app-limited behind a standing queue, a frame a round trip */
    CHECK(aged < 300, "queued frames: estimate %d kB/s", aged);
    aged = sample_rounds(6000, 40, 0);          /* a frame of 5 segments a round trip: 1.2 Mbit/s */
    CHECK(aged < 200, "frames at a policer's rate: estimate %d kB/s", aged);
    return g_fail != before;
}

/* path_rate: the model's rate while the target is under it for the
   application sending less - a still desktop after a path change, the target
   from a young model; the target itself while evidence holds it down (a
   ceiling here, then the cap that set it for RATE_CEIL_MS), and the model's
   again once that is over, the target still where the ceiling left it */
static int path_rate(void)
{
    anl_t w;
    anl_stats st;
    uint32_t model;
    int i, before = g_fail;
    path_before(&w, 55000);                                     /* the relay at 0.44 Mbit/s; then the direct path */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 25; w.min_rtt = 25; w.btl_bw = 350000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);
    loss_step(&w, 5000, 0);                                     /* measured young (STARTUP ended early): 2.8 Mbit/s */
    w.btl_bw = 3000000;                                         /* a key frame's samples: 24 Mbit/s */
    w.app_limited = 1;
    for (i = 0; i < 10; i++) loss_step(&w, 5000, 0);            /* a still desktop: 200 kbit/s */
    anl_get_stats(&w, &st);
    model = (uint32_t)rate_margin(rate_pay(&w, bbr_bw(&w)));
    CHECK(w.rate.target < 400000 && WHYN(w, ANL_RATE_HOLD) > 0, "a still desktop: the target held, %u", w.rate.target);
    CHECK(st.path_rate == model && model > 1500000, "path_rate is the model's: %u (model %u)", st.path_rate, model);
    for (i = 0; i < 3; i++) loss_step(&w, 40000, 40000);        /* half of what is sent lost: a ceiling */
    anl_get_stats(&w, &st);
    CHECK(WHYN(w, ANL_RATE_CAP) > 0 && st.path_rate == w.rate.target && st.path_rate < model / 2,
          "a ceiling: path_rate is the target, %u (target %u, caps %u)", st.path_rate, w.rate.target, WHYN(w, ANL_RATE_CAP));
    w.rate.ceil_ts = 0;
    for (i = 0; i < 5; i++) loss_step(&w, 5000, 0);             /* the ceiling dropped a second on, the desktop still */
    anl_get_stats(&w, &st);
    CHECK(st.path_rate == w.rate.target, "the cap's evidence stands: %u (target %u)", st.path_rate, w.rate.target);
    for (i = 0; i < RATE_CEIL_MS / 200; i++) loss_step(&w, 5000, 0);
    anl_get_stats(&w, &st);
    CHECK(w.rate.target < model / 2 && st.path_rate == model, "the evidence over: path_rate is the model's, %u (target %u, model %u)",
          st.path_rate, w.rate.target, model);
    return g_fail != before;
}

/* The app-limited mark counts what is in flight by the average segment: with
   small segments in the average a frame of full ones passes it half
   delivered. It is renewed while the sender has had nothing waiting since
   (the next frame starts on an idle path), and ends once data waited. */
static int dry_mark(void)
{
    static anl_t w;
    bbr_sample rs;
    int before = g_fail;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.avg_seg = 300; w.min_rtt = 20; w.rx_srtt = 25;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 5000000; w.current = 100000;
    memset(&rs, 0, sizeof rs);
    /* 20 full segments in flight, marked at 20 average ones; 10 delivered */
    w.delivered = 1000000; w.inflight_segs = 10;
    w.app_limited = (1000000 + 20 * 300) | 1;
    w.delivered += 10 * 1200;
    ST_SET(w.out_f, OUT_F_DRY);
    bbr_on_ack(&w, &rs);
    CHECK(w.app_limited > w.delivered, "nothing waiting: the mark at %llu, delivered %llu",
          (unsigned long long)w.app_limited, (unsigned long long)w.delivered);
    w.delivered = w.app_limited + 1200;
    ST_CLR(w.out_f, OUT_F_DRY);
    bbr_on_ack(&w, &rs);
    CHECK(w.app_limited == 0, "data waited: the mark %llu", (unsigned long long)w.app_limited);
    return g_fail != before;
}

static void test_target_rate_paths(void)
{
    printf("[target rate: a still source, a dozing radio, jitter, a policer, an outage, another path]\n");
    (void)old_path_echo();
    (void)path_transit();
    (void)quiet_burst();
    (void)standing_queue();
    (void)dozing_receiver();
    (void)wifi_jitter();
    (void)jitter_window();
    (void)loss_ceiling();
    (void)path_gone();
    (void)path_silent();
    (void)path_change();
    (void)stall_restore();
    (void)path_stall();
    (void)path_start();
    (void)outage_restore();
    (void)queue_delivery();
    (void)queue_return();
    (void)outage_short();
    (void)queue_rounds();
    (void)queue_evidence_cut();
    (void)small_samples();
    (void)path_rate();
    (void)dry_mark();
}

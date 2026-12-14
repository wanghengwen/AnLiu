/*
 * anliu.h - AnLiu（暗流）: an encrypted, multi-stream, semi-reliable ARQ
 * protocol over UDP, modelled after ikcp.
 *
 * See docs/DESIGN.md for the wire format and protocol rules.
 *
 * Threading: like ikcp, all calls on one anl_t must be serialised by the
 * caller. Different anl_t instances share only immutable GF tables. Each
 * connection allocates through the allocator in its anl_config (malloc_fn /
 * free_fn with alloc_user), from within the calls on that connection only.
 *
 * Callbacks run synchronously, inside the anl_* call that triggers them:
 *
 *   callback   called from                          may call
 *   ---------  -----------------------------------  ------------------------------
 *   output     anl_flush, anl_update, anl_input     nothing of anl_*
 *              (immediate ACKs), anl_stream_open
 *              (OPEN), anl_stream_close (CLOSE),
 *              the send calls of a stream with
 *              flush_on_send
 *   accept     anl_input                            anl_stream_set_user and the stream
 *                                                   getters (id, tag, mode, conn, get_user)
 *   rate       anl_update, anl_input, anl_flush     anl_get_stats, anl_stream_get_stats
 *   report     anl_input                            anl_get_stats, anl_stream_get_stats
 *
 * Anything else from inside a callback (a send, a close, anl_input) is
 * undefined behaviour: the library is in the middle of a datagram.
 */
#ifndef ANLIU_H
#define ANLIU_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*---------------------------------------------------------------------
 * limits (the wire version is internal: both ends run the same release)
 *---------------------------------------------------------------------*/
#define ANL_MAX_STREAMS     64      /* streams on a connection at once, both sides' and the
                                       default stream included (DESIGN 6.1) */
#define ANL_SID_DEFAULT     0       /* the default stream, created with the connection */
#define ANL_MAX_WND         32768   /* 24-bit sn requires wnd << 2^23; window fields are 16 bits */
#define ANL_MAX_PRIO        4       /* prio 0 (highest) .. 3 */
#define ANL_PSK_SIZE        32
#define ANL_MAX_PAD         255     /* pad length is stored in one byte */

#define ANL_TAG_SIZE        12      /* SipHash-2-4-128 truncated, doubles as nonce */
#define ANL_HDR_SIZE        11      /* conv(4) + flg(1) + ts(2) + pn(4) */
#define ANL_OVERHEAD        (ANL_TAG_SIZE + ANL_HDR_SIZE)   /* 23 */
#define ANL_MTU_MIN         107     /* the smallest mtu: a datagram must hold one segment with
                                       its largest header and stream parameters, and 64 bytes */

/*---------------------------------------------------------------------
 * return codes
 *---------------------------------------------------------------------*/
#define ANL_OK              0
#define ANL_EINVAL         -1       /* invalid argument */
#define ANL_EMODE          -3       /* API does not match stream mode */
#define ANL_EAGAIN         -4       /* nothing to read */
#define ANL_EBUFSIZE       -5       /* receive buffer too small */
#define ANL_ETOOBIG        -6       /* too many fragments (> peer rcv_wnd) */
#define ANL_EDROPPED       -7       /* frame dropped (drop_until_key): a key frame (or a frame
                                       before it) was abandoned - send a key frame now rather than
                                       at the end of the GOP; every non-key frame is refused until then */
#define ANL_EAUTH          -8       /* auth failed: drop SILENTLY, never reply */
#define ANL_ECONV          -9       /* conv mismatch */
#define ANL_EFORMAT       -10       /* malformed packet */
#define ANL_ENOMEM        -11       /* allocation failed */
#define ANL_ECLOSED       -13       /* stream over: the peer closed it or does not have it (any more) */
#define ANL_ESTALE        -14       /* datagram ts outside time window, dropped */
#define ANL_EDEAD         -15       /* connection is dead (dead_link / idle timeout) */
#define ANL_EBUSY         -16       /* anl_stream_open: ANL_MAX_STREAMS streams on the connection - closed
                                       ones the peer has not confirmed yet, and handles of streams that
                                       are over but not released by anl_stream_close, included; retry
                                       later. ANL_OPT_MTU: a stream with FEC needs the larger size */
#define ANL_EREPLAY       -17       /* datagram pn seen already or below the replay window (DESIGN 4.3), dropped */
#define ANL_ENOSID        -18       /* the connection's sids are used up (about 2^24 opens per side,
                                       DESIGN 6.1): open a new connection */

/*---------------------------------------------------------------------
 * roles / modes / flags
 *---------------------------------------------------------------------*/
/* BBR states (anl_stats.cc_state); congestion control is always BBR (DESIGN 6.8) */
#define ANL_BBR_STARTUP     0
#define ANL_BBR_DRAIN       1
#define ANL_BBR_PROBE_BW    2
#define ANL_BBR_PROBE_RTT   3
#define ANL_ROLE_CLIENT     0       /* the two ends MUST use different roles */
#define ANL_ROLE_SERVER     1

#define ANL_RELIABLE        0       /* ikcp-like reliable stream */
#define ANL_SEMI            1       /* semi-reliable frame stream */

#define ANL_FEC_RTT_AUTO   -1       /* adaptive FEC while estimated recovery cannot make
                                       fec_deadline_ms and the path loses packets (DESIGN 8.6) */

#define ANL_FRAME_KEY       1       /* key frame */

/* stream states as reported by anl_stream_get_stats */
#define ANL_STREAM_OPENING  0       /* opened here, nothing heard from the peer yet (data is sent anyway) */
#define ANL_STREAM_OPEN     1
#define ANL_STREAM_CLOSED   2       /* closed or refused by the peer, reset, or a rule broken */

/*---------------------------------------------------------------------
 * configuration
 *---------------------------------------------------------------------*/
typedef void (*anl_rng_fn)(void *user, uint8_t *buf, size_t n);
/* a connection's allocator: user is anl_config.alloc_user; free_fn is never
   called with NULL */
typedef void *(*anl_malloc_fn)(void *user, size_t size);
typedef void (*anl_free_fn)(void *user, void *ptr);

/* Start from anl_config_default. anl_create fails (NULL) for an invalid role,
 * mtu, mtu_max, pad_max, default window, ts_window_ms > 30000, or only one of
 * malloc_fn / free_fn. Other fields are not rejected: 0 or less means the
 * default shown here (off for keepalive_ms, idle_timeout_ms, pace_rate,
 * start_rate), interval is capped at 5000 and rto_min_ms at 60000. */
typedef struct anl_config {
    uint8_t psk[ANL_PSK_SIZE];  /* pre-shared key, 32 random bytes. Rotate it before all connections
                                   using it, both directions together, have sent 2^40 datagrams
                                   (DESIGN 3.7). Every holder can forge datagrams for any conv:
                                   share it only among endpoints that trust each other. Under one
                                   psk give each connection its own conv - two with the same conv
                                   accept each other's datagrams */
    int role;                   /* ANL_ROLE_CLIENT / ANL_ROLE_SERVER */
    int mtu;                    /* 1400, ANL_MTU_MIN .. 65535: the datagram size sent;
                                   anl_set_option(ANL_OPT_MTU) changes it later */
    int mtu_max;                /* 0 = mtu. The largest datagram this connection builds or accepts
                                   (buffers are this size); ANL_OPT_MTU may go up to it. Set it to the
                                   largest transport you may switch to (e.g. a TCP / WebSocket
                                   carrier), mtu to the one you start on */
    int rto_min_ms;             /* 30: the retransmission timeout never goes below it (ANL_OPT_RTO_MIN) */
    int fast_retrans;           /* 1: RACK retransmits a segment once later datagrams were
                                   acknowledged; 0 = only the timeout retransmits (ANL_OPT_FAST_RETRANS) */
    int cc_ignore_loss;         /* 0; 1 = congestion control and the bandwidth estimate take no loss
                                   as a signal: no inflight bound, no policer detection, no packet
                                   conservation after a timeout. For a carrier that never loses (TCP)
                                   whose queueing the timers read as loss (ANL_OPT_CC_IGNORE_LOSS) */
    int pad_max;                /* 32: datagrams without data (ACK, control) get 1..pad_max
                                   random bytes; data datagrams none. 0 = no padding; <= ANL_MAX_PAD */
    anl_rng_fn rng;             /* NULL = built-in ChaCha20 PRNG seeded from the psk; called with the
                                   anl_create user. Used only for the padding (length and bytes) and
                                   the timing of bandwidth probes - never for keys or nonces - so it
                                   need not be cryptographic; a predictable one makes the padding
                                   lengths predictable */
    anl_malloc_fn malloc_fn;    /* NULL (with free_fn NULL) = malloc / free; set both or neither.
                                   Everything the connection and its streams hold, the anl_t
                                   itself included, comes from it and goes back by anl_release */
    anl_free_fn free_fn;
    void *alloc_user;           /* passed to malloc_fn / free_fn */
    int interval;               /* 20 ms (ikcp default is 100) */
    int init_cwnd;              /* 16 segments: initial cwnd and app-limited burst floor;
                                  also seeds pacing before the first bandwidth sample */
    int dead_link;              /* 20: the connection dies when a reliable segment has been sent
                                   this many times (first send included) or a FWD retried more
                                   often. The retries back off, so this takes minutes, not 20
                                   round trips (DESIGN 6.3) */
    int ts_window_ms;           /* 1000, fixed; not tied to RTO; <= 30000 (16-bit ts, DESIGN 4.2);
                                   a sid of the peer's rests at least this + 1 s after its
                                   stream went (DESIGN 6.1) */
    int keepalive_ms;           /* 0 = off; keepalive datagrams are always padded */
    int idle_timeout_ms;        /* SERVER default 30000, CLIENT default 0 */
    int pace_rate;              /* bytes/s; 0 = BBR alone (gain * bandwidth estimate), > 0 = upper
                                   bound on the BBR rate (e.g. an uplink quota) */
    int pace_burst;             /* token bucket size in bytes; 0 = 4 * mtu */
    int default_snd_wnd;        /* default stream (sid 0) send window, 4096 */
    int default_rcv_wnd;        /* default stream (sid 0) receive window, 4096 */
    int start_rate;             /* bytes/s; 0 (default) = off. The rate the path is expected to
                                   carry (e.g. 1.5..2 x the media bitrate, at most a known
                                   bottleneck): sending is paced at it from the start instead of
                                   an initial-window burst, so a first key frame goes out in one
                                   flight without overrunning a shallow bottleneck; pace_burst
                                   then defaults to one datagram (DESIGN 6.8) */
} anl_config;

typedef struct anl_stream_opt {
    /* mode, tag, rcv_wnd and stream are chosen by the opening side and carried
     * to the peer with the first segments; the accepting side adopts them */
    int mode;                   /* ANL_RELIABLE / ANL_SEMI */
    int tag;                    /* application-defined 0..65535 */
    int prio;                   /* 0..3, 0 highest, default 2; weights 8/4/2/1 */
    int snd_wnd;                /* reliable 4096, semi 512: segments in flight. It does not bound
                                   the send queue - sends are never refused for queueing too much:
                                   watch anl_stream_waitsnd (semi streams: max_age_ms / max_bytes) */
    int rcv_wnd;                /* reliable 4096 (5.6 MB: 10 MB/s up to 500 ms RTT), semi 512,
                                   max ANL_MAX_WND; same on both ends */
    int stream;                 /* reliable only: byte-stream mode */
    int flush_on_send;          /* semi default 1, reliable default 0 */
    int fec;                    /* Reed-Solomon parity (DESIGN 8). Enable at both ends.
                                   0 = off (reliable default); > 0 = always on, fec_ratio parities;
                                   ANL_FEC_RTT_AUTO (semi default) = parity only while a
                                   retransmission could not repair a frame within fec_deadline_ms
                                   and the path loses packets (at least about 1%) - no cost on a
                                   short or clean path. Choose AUTO for media, > 0 when even one
                                   retransmission is too late. Thresholds and budgets: DESIGN 8.6 */
    int fec_ratio;              /* fec > 0: parities per 100 data packets, 1..100, default 25
                                   (about that much more bandwidth); 0 = adapt 10..100 to the losses
                                   the peer reports FEC did not repair (DESIGN 8.5). AUTO always adapts */
    int fec_deadline_ms;        /* adaptive FEC: a loss whose estimated recovery arrives within this
                                   (from enqueue) needs no FEC - also the RTT-auto gate's target;
                                   0 = semi max_age_ms / 2, reliable none */
    int latency_rtt;            /* semi only: 0 (default) = off; N = 1..16: the application can
                                   wait N path round trips for a frame (SRT advises a latency of
                                   3..4 RTT): fec_deadline_ms grows to N x min RTT, at most
                                   max_age_ms, so a long path repairs more by retransmission and
                                   sends less parity - less bandwidth, more latency. Raise
                                   max_age_ms with it: with 500 ms one retry no longer fits
                                   beyond ~250 ms RTT (DESIGN 8.6) */
    int max_age_ms;             /* semi only: 500, 0 = unlimited */
    int max_bytes;              /* semi only: 0 = unlimited */
    int drop_until_key;         /* semi only: 0; 1 = after a dropped frame drop the non-key frames
                                   up to the next key frame. Key frames are not given up for
                                   max_age_ms (nor a frame sent behind one still out), up to
                                   10 s; the receiver should set rcv_deadline_ms 0 (DESIGN 7.3).
                                   The other frames: max_age_ms counts from a frame's first
                                   send and only after its first retransmission; frames
                                   waiting to go are replaced by the next key frame, or cut
                                   (and refused until one, ANL_EDROPPED) once they have waited
                                   max_age_ms and are more bytes than the last key frame */
    int rcv_deadline_ms;        /* semi only: -1 (default) = 3/5 of the local max_age_ms, 0 = off,
                                   >0 = max gap wait after later data reveals a missing segment.
                                   Skips to a later frame without waiting for sender FWD;
                                   checked on update/flush, not absolute sender frame age.
                                   Set the receiver's local options in the accept callback. */
    int rcv_drop_until_key;     /* semi only: after a lost frame discard non-key frames until the
                                   next key frame (they cannot be decoded); 0 = off */
    int report;                 /* receiver: send delay reports to the peer (DESIGN 6.9); 1 by
                                   default in both modes (the sender's policer detection uses them) */
} anl_stream_opt;

typedef struct anl_frame_info {
    uint32_t frame_no;          /* protocol-assigned, from 0 */
    int      flags;             /* ANL_FRAME_KEY */
    uint32_t lost_before;       /* frames lost since last delivered one */
} anl_frame_info;

/*---------------------------------------------------------------------
 * statistics
 *---------------------------------------------------------------------*/
/* target_rate's steps (DESIGN 6.10): what set a step's target and what it
   went by, one bit each - counted in anl_stats.rate_why (rate_why[k]: steps
   with bit k), kept with a step that took over a quarter off the target
   (anl_rate_drop.why) */
#define ANL_RATE_QUEUE      0x0001  /* srtt well above its minimum by our load: the queue branch */
#define ANL_RATE_CUT        0x0002  /* ... and the target cut to what the path delivers */
#define ANL_RATE_CAP        0x0004  /* capped at the payload delivered: delivery short with a queue, or over a
                                       quarter lost - then a new ceiling */
#define ANL_RATE_HOLD       0x0008  /* held: the application sent under 4/5 of the target */
#define ANL_RATE_FLOOR      0x0010  /* at the floor, BBR's smallest window */
#define ANL_RATE_SHORT      0x0020  /* in the capacity-short state */
#define ANL_RATE_NOEV       0x0040  /* held: srtt above its minimum without evidence that our load made the queue */
#define ANL_RATE_DEEP       0x0080  /* set under half the last target */
#define ANL_RATE_RESTORE    0x0100  /* back towards the target before a stall */
#define ANL_RATE_EV_BACKLOG 0x0200  /* evidence the queue is ours: a sender backlog kept */
#define ANL_RATE_EV_ROUNDS  0x0400  /* ... loaded rounds with a queue in a row */
#define ANL_RATE_EV_SHORT   0x0800  /* ... delivery short on two steps in a row, the application not idle;
                                       or over a quarter lost on two */
#define ANL_RATE_SHORT1     0x1000  /* delivery short on this step (under 3/4 of what was sent a round trip
                                       earlier, or capacity short) */
#define ANL_RATE_LOSSY      0x2000  /* over a quarter lost on this step */
#define ANL_RATE_CEIL       0x4000  /* held under the ceiling a cap left */
#define ANL_RATE_GONE       0x8000  /* the path gone (nothing acknowledged for a round trip and a second), or
                                       back and its loss not shown yet */
#define ANL_RATE_EV         (ANL_RATE_EV_BACKLOG | ANL_RATE_EV_ROUNDS | ANL_RATE_EV_SHORT)
#define ANL_RATE_WHYS       16
/* a step that set the target under 3/4 of the one before (anl_stats.drops):
   when (ms clock), the targets before and after, the model's rate and the
   target before the cap at delivery (bytes/s), srtt and its minimum (ms) */
#define ANL_RATE_DROPS 8
typedef struct {
    uint32_t ts, last, target, model, branch, srtt, rmin;
    uint16_t why;               /* ANL_RATE_* */
} anl_rate_drop;

typedef struct anl_stats {
    uint32_t srtt, rttval, rto;         /* ms */
    uint32_t cwnd, inflight;            /* segments */
    uint32_t bw_estimate;               /* bytes/s, BBR bottleneck bandwidth (0 until the first sample) */
    int bw_app_limited;                 /* 1: the sender used less than bw_estimate, the real
                                           bandwidth may be higher (the estimate is a lower bound) */
    uint32_t bw_estimate_age_ms;        /* since the last sample that measured the path (not
                                           app-limited); 0xffffffff = none yet. While the application
                                           sends less, bw_estimate keeps that old peak - for an
                                           encoder use target_rate (DESIGN 6.8, 6.10) */
    uint32_t min_rtt;                   /* ms */
    int cc_state;                       /* ANL_BBR_STARTUP .. ANL_BBR_PROBE_RTT */
    uint32_t retrans;                   /* total retransmitted segments */
    uint32_t rto_spurious;              /* timeout retransmissions the peer already had: their ACKs were
                                           lost or late, not the data (not counted as loss, DESIGN 6.3) */
    uint32_t pace_rate;                 /* effective pacing rate, bytes/s */
    uint32_t target_rate;               /* payload bytes/s the application may send over all streams:
                                           bw_estimate less headers, FEC parities, retransmissions and
                                           a 10% margin; ordinary growth at most 25%/s,
                                           including app-limited probing (DESIGN 6.10). While the path
                                           is gone - nothing acknowledged for a round trip and a second
                                           with segments in flight - the smallest window's rate, and
                                           what it was again with the first delivery */
    uint32_t path_rate;                 /* payload bytes/s the path is taken to carry: what target_rate
                                           would be with the application sending all of it. target_rate
                                           itself while evidence holds it down (capacity short, a ceiling,
                                           for 15 s a queue's cut or a cap at what is delivered). For the
                                           size of a burst - a key frame - not for a steady rate
                                           (DESIGN 6.10) */
    uint32_t rcv_bytes;                 /* bytes held in all receive buffers */
    uint64_t tx_datagrams, rx_datagrams;
    uint64_t rx_auth_fail, rx_stale;    /* ANL_EAUTH / ANL_ESTALE drops */
    uint64_t rx_replay;                 /* ANL_EREPLAY drops */
    int capacity_short;                 /* 1: the bottleneck is slower than the media - the path delivers
                                           well under what is sent, or frames expire unsent; adaptive FEC
                                           sends no parity meanwhile (DESIGN 8.6) */
    uint32_t streams;                   /* streams holding a sid here, both sides' and the default one */
    uint32_t streams_closing;           /* closed here, the peer's confirmation not in yet (DESIGN 6.1) */
    uint32_t streams_held;              /* over (closed or refused by the peer, reset) but not released by
                                           anl_stream_close yet. An open fails with ANL_EBUSY, and a peer's
                                           open is refused, once streams + streams_held + streams_closing
                                           (peer's open: streams + streams_held) reaches ANL_MAX_STREAMS */
    /* target_rate's steps (every 200 ms) since the start, and those with each
       ANL_RATE_* bit - a step may count under several; the last ANL_RATE_DROPS
       that set the target under 3/4 of the one before,
       drops[(drop_n - k) % ANL_RATE_DROPS] the k-th last (diagnostics) */
    uint32_t rate_steps, rate_why[ANL_RATE_WHYS];
    uint32_t drop_n;
    anl_rate_drop drops[ANL_RATE_DROPS];
    uint32_t rate_queue_ms;             /* srtt above its minimum at the last step */
    uint32_t rate_pay_avg, rate_dlv_avg; /* payload sent / delivered, bytes/s, over the last steps */
    uint32_t rate_ceil, rate_ceil_ms;   /* the ceiling a cap left, payload bytes/s, and how long it holds in all (0: none now) */
    /* Diagnostics: what the bandwidth estimate is made of and what lowered it
       (counts since the start) */
    uint32_t est_btl, est_lo;           /* the filter's max and the loss bound (0: none), bytes/s */
    int      est_lt_state;              /* long-term policer detection: 0 watching, else testing / policed */
    uint32_t est_lt_rate;               /* ... its rate, bytes/s */
    uint32_t est_loss;                  /* smoothed per-round loss, 1/256 */
    uint32_t est_reset, est_trim;       /* the filter restarted from / trimmed to a rate */
    uint32_t est_lo_cuts;               /* congestive rounds that set the loss bound below the estimate */
    uint32_t est_policed;               /* policer verdicts */
    uint32_t est_expire;                /* filter advances that halved the estimate (its peak aged out) */
    uint32_t est_measured;              /* app-limited samples behind a standing queue counted as measuring the path */
    uint32_t est_small;                 /* samples that sent and delivered under BBR's smallest window, kept out of
                                           the bandwidth filter */
    uint32_t est_small_queued;          /* ... app-limited behind a queue, not counted as measuring the path */
    /* the last rate sample the bandwidth filter took under an eighth of the
       estimate (diagnostics): bytes/s, bytes delivered and sent over it, its send and
       ACK intervals and round trip (ms), segments in flight at its ACK */
    uint32_t low_n, low_bw, low_delivered, low_sent;
    int32_t  low_send_el, low_ack_el, low_rtt;
    uint32_t low_inflight;
} anl_stats;

/* delay seen by a stream's receiver (DESIGN 6.9). Delays are relative to the
 * smallest one-way transit of the last 10 s: queueing, retransmission and
 * reassembly on top of the path's propagation time. */
typedef struct anl_delay_report {
    int      valid;             /* 0 until the first measurement / report */
    uint32_t age_ms;            /* since it was measured / arrived */
    uint32_t jitter_ms;         /* interarrival jitter (RFC 3550) */
    uint32_t qdelay_avg_ms, qdelay_max_ms;          /* per packet, over the last interval */
    uint32_t frame_delay_avg_ms, frame_delay_max_ms;/* from the earliest fragment's send time to
                                                       the frame being complete */
    uint32_t frames;            /* frames (messages) completed in the last interval */
    uint32_t frames_skipped;    /* receiver skip operations, possibly spanning several frames;
                                   cumulative, mod 65536 in reports; not an exact lost-frame count */
    uint32_t fec_recovered;     /* receiver's total (mod 65536 in reports) */
    uint32_t rx_bytes;          /* the receiver's whole connection: data and parity bytes arrived from
                                   the network, wire estimate, cumulative mod 2^32 */
} anl_delay_report;

typedef struct anl_stream_stats {
    int      state;             /* ANL_STREAM_OPENING .. ANL_STREAM_CLOSED */
    uint32_t wait_snd;          /* segments in snd_queue + snd_buf */
    uint32_t backlog_bytes;     /* unacknowledged bytes */
    uint32_t rmt_wnd;           /* segments the peer can take now */
    uint32_t retrans;           /* retransmitted segments, total */
    uint32_t frames_dropped;    /* dropped by sender (age / bytes) */
    uint32_t frames_skipped;    /* receiver skip operations (FWD / deadline / broken frame);
                                   one operation can skip several frames; see fi.lost_before */
    uint32_t fec_recovered;
    uint32_t fec_ratio;         /* sender: nominal parity/data packet ratio; the adaptive loss
                                   floor may raise actual parity; not a wire-byte ratio/cap.
                                   0 while the RTT-auto gate is closed (key frames may still get
                                   parity) */
    uint32_t frames_discarded;  /* receiver: undecodable frames discarded (rcv_drop_until_key) */
    anl_delay_report rx;        /* receiver: measured here, on what the peer sends */
    anl_delay_report peer;      /* sender: the peer's latest report on what we send */
    uint32_t frames_out;        /* sender: frames whose first segment went out (cumulative, wraps) */
    uint32_t wait_out_ms;       /* sender: their waits in the send queue, from anl_stream_send_frame
                                   to that first transmission (cumulative ms, wraps); frames that
                                   expire unsent are in frames_dropped instead */
} anl_stream_stats;

typedef struct anl_s anl_t;
typedef struct anl_stream anl_stream_t;

/* Sends one finished datagram (DESIGN 3.2). buf is the library's own and is
 * not used after the call: the callback may rewrite it in place - typically
 * the clear tag + conv (the first 16 bytes), e.g. to encrypt them - but not
 * its length. The receiver undoes that in its own buffer before
 * anl_peek_conv / anl_input. Must not call anl_* functions. The return value
 * is ignored (kept for the ikcp signature). */
typedef int (*anl_output_fn)(char *buf, int len, anl_t *w, void *user);

/* Called from anl_input when the peer opens a new stream. s is the new
 * stream (anl_stream_tag / anl_stream_id tell what it is); opt is pre-filled
 * with anl_stream_opt_default(peer mode) plus the peer's mode / stream / tag /
 * rcv_wnd, and the callback may change any local option except those four.
 * Return 0 to accept (the application then owns s and must anl_stream_close
 * it), < 0 to refuse (s is freed, the peer gets an RST). The peer's rcv_wnd
 * (up to ANL_MAX_WND) is what this end may have to hold for the stream -
 * about 49 MB at 32768 full segments with a 1400 MTU, read or not -
 * so with an untrusted peer refuse what exceeds the budget (DESIGN 6.1).
 * Without a callback every stream is accepted. Like the output
 * callback it may only call anl_stream_set_user and the read-only stream
 * metadata getters (id, tag, mode, conn, get_user). */
typedef int (*anl_accept_fn)(anl_t *w, anl_stream_t *s, anl_stream_opt *opt, void *user);

/* Called from anl_update / anl_input / anl_flush when stats.target_rate
 * changed by 5% or more (DESIGN 6.10), e.g. to set the encoder bitrate.
 * Like the accept callback it must not call anl_* functions, except the
 * read-only anl_get_stats / anl_stream_get_stats. */
typedef void (*anl_rate_fn)(anl_t *w, uint32_t target_rate, void *user);

/* Called from anl_input when the peer's delay report for stream s arrives
 * (DESIGN 6.9). Same restrictions as the rate callback. */
typedef void (*anl_report_fn)(anl_t *w, anl_stream_t *s, const anl_delay_report *r, void *user);

/* Options that can change while the connection runs (anl_set_option), for a
 * connection that moves between carriers - UDP and a reliable stream such as
 * TCP / WebSocket - or between paths under one (ANL_OPT_PATH). The first three
 * are the whole of the difference between the carriers. */
#define ANL_OPT_MTU             1   /* datagram size, ANL_MTU_MIN .. mtu_max.
                                       Segments cut afterwards use it; ones already cut keep their size and
                                       go out in a datagram as large as they need (at most mtu_max), so
                                       after a shrink the old flight is still larger than the new mtu.
                                       Streams with FEC keep the segment size they were opened with:
                                       a shrink below it fails with ANL_EBUSY */
#define ANL_OPT_RTO_MIN         2   /* ms, 1 .. 60000 */
#define ANL_OPT_FAST_RETRANS    3   /* 0 / 1 */
#define ANL_OPT_CC_IGNORE_LOSS  4   /* 0 / 1 */
#define ANL_OPT_CARRIER         5   /* ANL_CARRIER_DGRAM (default) / ANL_CARRIER_STREAM: what the output
                                       callback sends over. STREAM is a carrier that does not lose (TCP,
                                       WebSocket): no fast retransmission, RTO at least 1 s, loss is no
                                       congestion signal, no FEC parity. A switch starts the RTT, RTO and
                                       bandwidth model over and retransmits what is unacknowledged once
                                       (the old path may have lost it). DGRAM restores the values given to
                                       anl_create. Options set afterwards override until the next switch;
                                       ANL_OPT_MTU is not part of it - set it with the switch */
#define ANL_CARRIER_DGRAM       0
#define ANL_CARRIER_STREAM      1
#define ANL_OPT_PATH            6   /* set: the path under the carrier is another one - a relay in place
                                       of the direct path or the reverse, another network. As a carrier
                                       switch - the RTT, RTO and bandwidth model start over, what is
                                       unacknowledged is retransmitted once - with the carrier and its
                                       settings kept. What the target rate learned of the old path (the RTT
                                       minimum, a ceiling, the target before a stall, capacity short) goes;
                                       the target itself stays until the new path is measured (value 0),
                                       or starts at the value, payload bytes/s: what a path of the new
                                       one's kind was left with.
                                       get: what this path is left with, to start the next of its kind -
                                       its target, the one before a stall it is in; 0 while it has shown
                                       nothing of itself (the target is the one it started with) */

void anl_config_default(anl_config *cfg, int role);
void anl_stream_opt_default(anl_stream_opt *opt, int mode);

/*---------------------------------------------------------------------
 * server demux
 *---------------------------------------------------------------------*/
/* conv of a datagram as it arrives, without keys or decryption: it travels
 * in the clear after the tag, only masked (DESIGN 3.4, 4). Unauthenticated -
 * use it to find the connection, then anl_input verifies the datagram.
 * Returns ANL_OK, or ANL_EFORMAT / ANL_EINVAL. */
int anl_peek_conv(const char *data, int size, uint32_t *conv);

/*---------------------------------------------------------------------
 * connection
 *---------------------------------------------------------------------*/
/* Create a connection; conv must be equal on both sides and non-zero (and
 * differ between connections under one psk). NULL for conv 0, a config
 * anl_config rejects (see there) or an allocation failure. */
anl_t   *anl_create(uint32_t conv, const anl_config *cfg, void *user);
uint32_t anl_conv(const anl_t *w);
void     anl_set_user(anl_t *w, void *user);            /* the user given to anl_create, passed to the callbacks */
void    *anl_get_user(const anl_t *w);
void     anl_release(anl_t *w);
void     anl_setoutput(anl_t *w, anl_output_fn output);
/* ANL_OPT_*: ANL_OK, ANL_EINVAL (unknown option or value out of range), or
 * ANL_EBUSY (ANL_OPT_MTU below a FEC stream's segment size) */
int      anl_set_option(anl_t *w, int opt, int value);
int      anl_get_option(const anl_t *w, int opt, int *value);   /* ANL_OK or ANL_EINVAL */
/* NULL (default) accepts every stream the peer opens, with default options
 * and the window the peer asks for - up to about 49 MB of receive memory per
 * stream, 63 streams. With an untrusted peer set a callback that refuses
 * what exceeds the budget (anl_accept_fn, DESIGN 6.1). */
void     anl_set_accept(anl_t *w, anl_accept_fn accept);
void     anl_set_rate_callback(anl_t *w, anl_rate_fn fn);
void     anl_set_report_callback(anl_t *w, anl_report_fn fn);

/* Feed a raw UDP datagram. Returns ANL_OK, or why it was dropped - none of
 * them harms the connection, the caller just goes on:
 *   ANL_EAUTH   not from the peer (forged, corrupted, other psk): never respond
 *   ANL_ECONV   authentic, but for another conv (a demux error)
 *   ANL_EREPLAY / ANL_ESTALE   authentic, a replay or too late; nothing of it is used
 *   ANL_EFORMAT  too short / long, or an authentic datagram the peer built wrong
 *               (segments before the bad one were taken)
 *   ANL_EINVAL  w or data NULL
 * It may send an ACK at once: the output callback may be invoked synchronously.
 * RTT samples use the timestamp most recently passed to anl_update; the library
 * has no system clock and cannot detect a stale caller-supplied timestamp.
 * Before input, call anl_update with the current monotonic millisecond whenever
 * it differs from that timestamp, even if anl_check's next timer is not due.
 * Recheck between datagrams in a receive batch, and bound batch work so timers
 * and application work also run. An update/output callback can itself take time;
 * avoid blocking it. Up to one interval of staleness is tolerated (DESIGN 6.8),
 * but larger gaps can underestimate RTT and corrupt the path model. */
int      anl_input(anl_t *w, const char *data, int size);

/* Drive timers; current is a monotonic millisecond clock. anl_check returns
 * the time - absolute, on the same clock, as in ikcp; not a delay - at which
 * anl_update should next be called: current itself when it is due now or the
 * connection has not started, current + interval once dead. It accounts for
 * pacing, keepalive (when output is set) and the idle timeout; drive a timer
 * from it (1..5 ms resolution recommended for real-time streams) to get
 * smooth output. */
void     anl_update(anl_t *w, uint32_t current);
uint32_t anl_check(const anl_t *w, uint32_t current);
void     anl_flush(anl_t *w);

/* 0 = alive, -1 = dead (dead_link or idle timeout; also for w NULL). Not an
 * ANL_E* code: on a dead connection the send and open calls return ANL_EDEAD */
int      anl_state(const anl_t *w);
int      anl_get_stats(const anl_t *w, anl_stats *out);     /* ANL_OK or ANL_EINVAL */

/*---------------------------------------------------------------------
 * default stream (sid 0): created with the connection on both sides, usable
 * at once, reliable byte stream (read like TCP, see anl_recv), strict priority over every
 * other stream, cannot be closed by either side: a segment of the peer's
 * that would reset another stream (a frame number, FWD, other stream
 * parameters) is dropped there (DESIGN 6.1). Windows: cfg.default_snd_wnd / default_rcv_wnd.
 *---------------------------------------------------------------------*/
/* Sends: ANL_OK when all len bytes (len > 0) are queued - not a byte count;
 * a byte stream takes a write whole or not at all - or an error with nothing
 * queued (ANL_EINVAL, ANL_EMODE, ANL_ECLOSED, ANL_EDEAD, ANL_ETOOBIG, ANL_ENOMEM;
 * frames also ANL_EDROPPED). The send queue has no bound: an application that
 * writes faster than the path carries must hold back by anl_waitsnd /
 * anl_stream_waitsnd (see snd_wnd). */
int      anl_send(anl_t *w, const char *buf, int len);
/* A byte stream (the default stream, and streams opened with opt.stream) is read
 * like TCP: anl_recv copies up to len bytes in order, across the sender's
 * writes, and returns how many (0 for len 0); a partly read segment stays for
 * the next call. anl_peeksize is the number of bytes readable now. Other
 * streams deliver one message per call (ANL_EBUFSIZE if it does not fit). */
int      anl_recv(anl_t *w, char *buf, int len);
int      anl_peeksize(anl_t *w);               /* not const: see anl_stream_peeksize */
int      anl_waitsnd(const anl_t *w);
anl_stream_t *anl_default_stream(anl_t *w);

/*---------------------------------------------------------------------
 * streams (handles)
 *
 * A handle is valid from anl_stream_open (or the accept callback) until the
 * application calls anl_stream_close on it (or anl_release). Closing tells
 * the peer, whose end is then over too. A stream the peer closes, refuses or
 * resets keeps its handle: what arrived in order before the peer's close
 * can still be read, then calls return ANL_ECLOSED, and the application
 * still has to close it.
 *---------------------------------------------------------------------*/
/* Opens a stream with an automatically allocated sid: the next one of this
 * side's parity (client even from 2, server odd from 1); no sid is used twice
 * on a connection (DESIGN 6.1). There is no handshake: the first segments
 * carry the stream parameters and the peer creates the stream on arrival.
 * Returns NULL on failure with the reason in *err (optional): ANL_EINVAL /
 * ANL_EDEAD / ANL_EBUSY (ANL_MAX_STREAMS open) / ANL_ENOSID (the sids are
 * used up) / ANL_ENOMEM. */
anl_stream_t *anl_stream_open(anl_t *w, const anl_stream_opt *opt, int *err);

/* Release the stream here and the handle: unsent, unacknowledged and unread
 * data is dropped; a stream whose data must arrive is closed once
 * anl_stream_waitsnd is 0. The peer is told (CLOSE, repeated until it
 * confirms; given up after dead_link unanswered ones): its end is over,
 * reads there return the data that had arrived
 * in order and then ANL_ECLOSED. Until the confirmation, about a round
 * trip, the place counts against anl_stream_open here, not against the
 * peer's opens. Afterwards the handle must not be used. The default stream
 * cannot be closed (ANL_EINVAL). */
int      anl_stream_close(anl_stream_t *s);

/* reliable stream: one message per anl_stream_recv, or bytes like TCP with
 * opt.stream (see anl_recv); ANL_ECLOSED once over (closed by the peer, reset) */
int      anl_stream_send(anl_stream_t *s, const char *buf, int len);
int      anl_stream_recv(anl_stream_t *s, char *buf, int len);

/* semi-reliable stream: frames. frame_no (optional) receives the assigned
 * number, even on ANL_EDROPPED. */
int      anl_stream_send_frame(anl_stream_t *s, int flags, const char *buf, int len,
                               uint32_t *frame_no);
int      anl_stream_recv_frame(anl_stream_t *s, char *buf, int len, anl_frame_info *info);

/* size of the next message / frame (a byte stream: the bytes readable now);
 * ANL_EAGAIN if none, ANL_ECLOSED once over and read.
 * Not const: on a semi-reliable stream it discards what can no longer be
 * delivered at the head of the queue (incomplete or undecodable frames; they
 * count in frames_discarded / frames_skipped). */
int      anl_stream_peeksize(anl_stream_t *s);
/* segments waiting to be sent or acknowledged */
int      anl_stream_waitsnd(const anl_stream_t *s);
/* Stops (1) or resumes (0) the sending of parity on a stream opened with FEC,
 * e.g. while the connection runs on a carrier that does not lose. Nothing is
 * collected or sent while paused; the stream keeps its buffers and its
 * segment size, so it can resume at any time. The receiver needs no change.
 * ANL_EMODE for a stream without FEC. */
int      anl_stream_fec_pause(anl_stream_t *s, int paused);
int      anl_stream_get_stats(const anl_stream_t *s, anl_stream_stats *out);   /* ANL_OK or ANL_EINVAL */

int      anl_stream_id(const anl_stream_t *s);          /* sid on the wire, same on both sides */
int      anl_stream_tag(const anl_stream_t *s);         /* tag given by the opening side */
anl_t   *anl_stream_conn(const anl_stream_t *s);
void     anl_stream_set_user(anl_stream_t *s, void *user);
void    *anl_stream_get_user(const anl_stream_t *s);
int      anl_stream_mode(const anl_stream_t *s);        /* ANL_RELIABLE or ANL_SEMI */

/* Streams that can be read now (data, or over). Writes up to max handles,
 * returns the total count. */
int      anl_readable(anl_t *w, anl_stream_t **out, int max);

#ifdef __cplusplus
}
#endif

#endif /* ANLIU_H */

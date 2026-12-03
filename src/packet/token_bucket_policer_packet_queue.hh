/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#ifndef TOKEN_BUCKET_POLICER_PACKET_QUEUE_HH
#define TOKEN_BUCKET_POLICER_PACKET_QUEUE_HH

#include <compare>
#include <cstdint>
#include <deque>
#include <list>
#include <fstream>
#include <map>
#include <string>

#include "abstract_packet_queue.hh"

/* A token-bucket policer with one bucket per flow: over-rate packets are
 * dropped rather than queued, so nothing picks up queuing delay. Put it behind
 * a link fast enough not to be the bottleneck.
 *
 *   rate=<kbit/s>   refill rate shared across active flows (default 10000)
 *   bytes=<bytes>   bucket size per flow (default 1500000)
 *   idle=<ms>       a flow idle this long claims no share (default 500)
 *   queue=<bytes>   cap on admitted packets awaiting the link (default 1000000)
 *   cross_port=<p>  turns on QLDL: names the cross traffic, so every other
 *                   flow counts as the video, whose rate and token bucket
 *                   occupancy are reported to qldl.log
 */
class TokenBucketPolicerPacketQueue : public AbstractPacketQueue
{
private:
    static constexpr unsigned int DEFAULT_RATE_KBPS = 10000;
    static constexpr unsigned int DEFAULT_BUCKET_BYTES = 1500000;
    static constexpr unsigned int DEFAULT_IDLE_MS = 500;
    static constexpr unsigned int DEFAULT_QUEUE_BYTES = 1000000;
    static constexpr const char * REPORT_FILE = "qldl.log";
    /* The paper reports when the bucket has moved by a fifth of its size */
    static constexpr double REPORT_FRACTION = 0.2;

    struct FlowKey
    {
        uint32_t src_ip { 0 };
        uint32_t dst_ip { 0 };
        uint16_t src_port { 0 };
        uint16_t dst_port { 0 };
        uint8_t protocol { 0 };

        auto operator<=>( const FlowKey & other ) const = default;
    };

    struct Bucket
    {
        double tokens { 0 };   /* fractional, so sub-byte refills are not lost */
        uint64_t last_packet_time { 0 };
        std::deque<QueuedPacket> admitted {};
        unsigned int admitted_bytes { 0 };
        bool scheduled { false };
        bool is_video { false };
        uint64_t admitted_total { 0 };
        double granted_bytes { 0 };
        std::list<FlowKey>::iterator active_it {};
    };

    const unsigned int rate_kbps_;
    const unsigned int bucket_bytes_;
    const unsigned int idle_ms_;
    const unsigned int queue_bytes_;
    const unsigned int cross_port_;

    uint64_t last_refill_time_ { 0 };
    bool started_ { false };

    std::ofstream report_ {};
    uint64_t report_window_start_ { 0 };
    double last_report_tbo_ { 0 };
    bool reported_once_ { false };

    unsigned int queue_size_in_bytes_ { 0 };
    unsigned int queue_size_in_packets_ { 0 };

    std::map<FlowKey, Bucket> buckets_ {};
    std::list<FlowKey> scheduled_flows_ {};  /* round-robin order */

    static unsigned int get_arg_or( const std::string & args,
                                    const std::string & name,
                                    const unsigned int fallback );
    static FlowKey extract_flow_key( const QueuedPacket & p );

    void refill( const uint64_t now );
    void maybe_report( const uint64_t now );
    void forget_idle_flows( const uint64_t now );

public:
    explicit TokenBucketPolicerPacketQueue( const std::string & args );

    void enqueue( QueuedPacket && p ) override;

    QueuedPacket dequeue( void ) override;

    bool empty( void ) const override;

    std::string to_string( void ) const override;

    unsigned int size_bytes( void ) const override;
    unsigned int size_packets( void ) const override;
};

#endif /* TOKEN_BUCKET_POLICER_PACKET_QUEUE_HH */

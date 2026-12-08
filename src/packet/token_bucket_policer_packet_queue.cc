/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <algorithm>
#include <cassert>
#include <cmath>
#include <stdexcept>
#include <vector>

#include "dropping_packet_queue.hh"
#include "timestamp.hh"
#include "token_bucket_policer_packet_queue.hh"

using namespace std;

unsigned int TokenBucketPolicerPacketQueue::get_arg_or( const string & args,
                                                        const string & name,
                                                        const unsigned int fallback )
{
    const unsigned int value = DroppingPacketQueue::get_arg( args, name );
    return value == 0 ? fallback : value;
}

TokenBucketPolicerPacketQueue::TokenBucketPolicerPacketQueue( const string & args )
    : rate_kbps_( get_arg_or( args, "rate", DEFAULT_RATE_KBPS ) ),
      bucket_bytes_( get_arg_or( args, "bytes", DEFAULT_BUCKET_BYTES ) ),
      idle_ms_( get_arg_or( args, "idle", DEFAULT_IDLE_MS ) ),
      queue_bytes_( get_arg_or( args, "queue", DEFAULT_QUEUE_BYTES ) ),
      cross_port_( DroppingPacketQueue::get_arg( args, "cross_port" ) ),
      current_dequeue_kbps_( rate_kbps_ )
{
    if ( not cross_port_ ) {
        return;
    }

    report_.open( REPORT_FILE );
    if ( not report_ ) {
        throw runtime_error( string( "policer: cannot write " ) + REPORT_FILE );
    }
    report_ << "# utc_ms dequeue_bps tbo_bytes bucket_bytes" << endl;
}

void TokenBucketPolicerPacketQueue::update_rate_window( const uint64_t now )
{
    if ( not cross_port_ or now < rate_window_start_ + RATE_WINDOW_MS ) {
        return;
    }

    const double elapsed_ms = static_cast<double>( now - rate_window_start_ );

    double others_kbps = 0;
    unsigned int others = 0;
    for ( auto & [key, bucket] : buckets_ ) {
        (void)key;
        if ( not bucket.is_video and bucket.window_arrival_bytes > 0 ) {
            others_kbps += bucket.window_arrival_bytes * 8.0 / elapsed_ms;
            others++;
        }
        bucket.window_arrival_bytes = 0;
    }

    current_dequeue_kbps_ = max( rate_kbps_ - others_kbps,
                                 double( rate_kbps_ ) / ( others + 1 ) );
    rate_window_start_ = now;
}

/* QLDL: the policer occasionally tells the sender the rate it is giving this
   flow and how full its bucket is, so the sender can slow down before the
   bucket empties. Occasionally means whenever the bucket has moved by a fifth
   of its size, plus once at setup or when the rate changes at a full bucket */
void TokenBucketPolicerPacketQueue::maybe_report( const uint64_t now )
{
    if ( not cross_port_ ) {
        return;
    }

    Bucket * video = nullptr;
    for ( auto & [key, bucket] : buckets_ ) {
        (void)key;
        if ( bucket.is_video
             and ( not video or bucket.admitted_total > video->admitted_total ) ) {
            video = &bucket;
        }
    }

    if ( not video ) {
        return;
    }

    const double tbo = video->tokens;
    const double moved = std::abs( tbo - last_report_tbo_ );
    const bool full_rate_sync = ( tbo >= bucket_bytes_ - 1e-6 )
                                and ( std::abs( current_dequeue_kbps_ - last_report_dequeue_kbps_ )
                                      >= rate_kbps_ * FULL_SYNC_RATE_FRACTION );

    if ( reported_once_ and moved < bucket_bytes_ * REPORT_FRACTION and not full_rate_sync ) {
        return;
    }

    report_ << initial_timestamp() + now << " "
            << llround( current_dequeue_kbps_ * 1000.0 ) << " "
            << llround( tbo ) << " " << bucket_bytes_ << endl;

    reported_once_ = true;
    last_report_tbo_ = tbo;
    last_report_dequeue_kbps_ = current_dequeue_kbps_;
}

/* Unpin flows only after a long idle period (60s in paper §4.3) */
void TokenBucketPolicerPacketQueue::forget_idle_flows( const uint64_t now )
{
    for ( auto it = buckets_.begin(); it != buckets_.end(); ) {
        const uint64_t age = now >= it->second.last_packet_time
                             ? now - it->second.last_packet_time
                             : 0;
        if ( age > UNPIN_IDLE_MS ) {
            it = buckets_.erase( it );
        } else {
            ++it;
        }
    }
}

/* Split (rate x elapsed) evenly between active flows, redistributing what the
   already-full ones cannot take */
void TokenBucketPolicerPacketQueue::refill( const uint64_t now )
{
    if ( now <= last_refill_time_ ) {
        return;
    }

    const uint64_t elapsed_ms = now - last_refill_time_;
    last_refill_time_ = now;

    /* kbit/s x ms = bits, / 8 = bytes */
    double budget = static_cast<double>( rate_kbps_ ) * elapsed_ms / 8.0;

    while ( budget > 0 ) {
        vector<Bucket *> hungry;
        for ( auto & [key, bucket] : buckets_ ) {
            (void)key;
            const uint64_t age = now >= bucket.last_packet_time
                                 ? now - bucket.last_packet_time
                                 : 0;
            if ( age <= idle_ms_ and bucket.tokens < bucket_bytes_ ) {
                hungry.push_back( &bucket );
            }
        }

        if ( hungry.empty() ) {
            break;
        }

        const double share = budget / hungry.size();
        double handed_out = 0;
        for ( Bucket * bucket : hungry ) {
            const double room = bucket_bytes_ - bucket->tokens;
            double give = share;
            if ( share >= room ) {
                give = room;
                bucket->tokens = bucket_bytes_;
            } else {
                bucket->tokens += give;
            }
            handed_out += give;
        }

        budget -= handed_out;

        /* Everyone took their full share, so nothing is left to redistribute */
        if ( handed_out >= share * hungry.size() - 1e-9 ) {
            break;
        }
    }
}

void TokenBucketPolicerPacketQueue::enqueue( QueuedPacket && p )
{
    const uint64_t now = p.arrival_time;

    refill( now );
    forget_idle_flows( now );
    update_rate_window( now );
    /* Check before spending tokens so a bucket that just refilled to full can
       report a recovered rate */
    maybe_report( now );

    const FlowKey key = extract_flow_key( p );
    auto [it, inserted] = buckets_.emplace( key, Bucket {} );
    Bucket & bucket = it->second;
    if ( inserted ) {
        /* A new flow starts with a full bucket, so its first burst passes */
        bucket.tokens = bucket_bytes_;
        bucket.is_video = key.dst_port != cross_port_;
    }
    bucket.last_packet_time = now;

    const unsigned int pkt_bytes = p.contents.size();
    bucket.window_arrival_bytes += pkt_bytes;

    /* No tokens: drop it, the policer's only way of saying no */
    if ( bucket.tokens < pkt_bytes ) {
        if ( inserted and pkt_bytes > bucket_bytes_ ) {
            buckets_.erase( it );
        }
        return;
    }

    /* Should never fill; if it does the link behind us is too slow */
    if ( queue_size_in_bytes_ + pkt_bytes > queue_bytes_ ) {
        return;
    }

    bucket.tokens -= pkt_bytes;
    bucket.admitted_total += pkt_bytes;

    admitted_.emplace_back( std::move( p ) );
    queue_size_in_bytes_ += pkt_bytes;

    maybe_report( now );
}

QueuedPacket TokenBucketPolicerPacketQueue::dequeue( void )
{
    assert( not empty() );

    QueuedPacket ret = std::move( admitted_.front() );
    admitted_.pop_front();
    queue_size_in_bytes_ -= ret.contents.size();

    return ret;
}

bool TokenBucketPolicerPacketQueue::empty( void ) const
{
    return admitted_.empty();
}

unsigned int TokenBucketPolicerPacketQueue::size_bytes( void ) const
{
    return queue_size_in_bytes_;
}

unsigned int TokenBucketPolicerPacketQueue::size_packets( void ) const
{
    return static_cast<unsigned int>( admitted_.size() );
}

string TokenBucketPolicerPacketQueue::to_string( void ) const
{
    return "token-bucket-policer [rate=" + std::to_string( rate_kbps_ ) +
           "kbps, bytes=" + std::to_string( bucket_bytes_ ) +
           ", idle=" + std::to_string( idle_ms_ ) + "ms]";
}

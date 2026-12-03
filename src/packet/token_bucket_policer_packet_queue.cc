/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <algorithm>
#include <arpa/inet.h>
#include <cassert>
#include <cstring>
#include <iterator>
#include <linux/if_ether.h>
#include <linux/if_tun.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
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

/* Same 5-tuple as the round-robin queue, so a flow means the same to both */
TokenBucketPolicerPacketQueue::FlowKey
TokenBucketPolicerPacketQueue::extract_flow_key( const QueuedPacket & p )
{
    FlowKey key {};

    if ( p.contents.size() < sizeof( tun_pi ) + sizeof( iphdr ) ) {
        return key;
    }

    const char * const data = p.contents.data();

    tun_pi pi {};
    memcpy( &pi, data, sizeof( pi ) );
    if ( ntohs( pi.proto ) != ETH_P_IP ) {
        return key;
    }

    iphdr ip {};
    memcpy( &ip, data + sizeof( tun_pi ), sizeof( ip ) );
    if ( ip.version != 4 ) {
        return key;
    }

    const size_t ihl = static_cast<size_t>( ip.ihl ) * 4;
    if ( ihl < sizeof( iphdr ) || p.contents.size() < sizeof( tun_pi ) + ihl ) {
        return key;
    }

    key.protocol = ip.protocol;
    key.src_ip = ntohl( ip.saddr );
    key.dst_ip = ntohl( ip.daddr );

    const bool is_non_fragmented = ( ntohs( ip.frag_off ) & IP_OFFMASK ) == 0;
    if ( is_non_fragmented ) {
        if ( key.protocol == IPPROTO_TCP &&
             p.contents.size() >= sizeof( tun_pi ) + ihl + sizeof( tcphdr ) ) {
            tcphdr tcp {};
            memcpy( &tcp, data + sizeof( tun_pi ) + ihl, sizeof( tcp ) );
            key.src_port = ntohs( tcp.source );
            key.dst_port = ntohs( tcp.dest );
        } else if ( key.protocol == IPPROTO_UDP &&
                    p.contents.size() >= sizeof( tun_pi ) + ihl + sizeof( udphdr ) ) {
            udphdr udp {};
            memcpy( &udp, data + sizeof( tun_pi ) + ihl, sizeof( udp ) );
            key.src_port = ntohs( udp.source );
            key.dst_port = ntohs( udp.dest );
        }
    }

    return key;
}

TokenBucketPolicerPacketQueue::TokenBucketPolicerPacketQueue( const string & args )
    : rate_kbps_( get_arg_or( args, "rate", DEFAULT_RATE_KBPS ) ),
      bucket_bytes_( get_arg_or( args, "bytes", DEFAULT_BUCKET_BYTES ) ),
      idle_ms_( get_arg_or( args, "idle", DEFAULT_IDLE_MS ) ),
      queue_bytes_( get_arg_or( args, "queue", DEFAULT_QUEUE_BYTES ) ),
      cross_port_( DroppingPacketQueue::get_arg( args, "cross_port" ) )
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

/* QLDL: the policer occasionally tells the sender the rate it is giving this
   flow and how full its bucket is, so the sender can slow down before the
   bucket empties. Occasionally means whenever the bucket has moved by a fifth
   of its size, which is a few times a minute, plus once at setup */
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

    double tbo = video ? video->tokens : bucket_bytes_;

    const double moved = tbo > last_report_tbo_ ? tbo - last_report_tbo_
                                                : last_report_tbo_ - tbo;
    if ( reported_once_ and moved < bucket_bytes_ * REPORT_FRACTION ) {
        return;
    }

    /* At setup the flow has its whole bucket and the policer's full rate */
    double dequeue_bps = static_cast<double>( rate_kbps_ ) * 1000;
    if ( reported_once_ and video and now > report_window_start_ ) {
        dequeue_bps = video->granted_bytes * 8000.0 / ( now - report_window_start_ );
    } else if ( not reported_once_ ) {
        tbo = bucket_bytes_;
    }

    report_ << initial_timestamp() + now << " " << static_cast<uint64_t>( dequeue_bps )
            << " " << static_cast<uint64_t>( tbo ) << " " << bucket_bytes_
            << endl;

    reported_once_ = true;
    last_report_tbo_ = tbo;
    for ( auto & [key, bucket] : buckets_ ) {
        (void)key;
        bucket.granted_bytes = 0;
    }
    report_window_start_ = now;
}

/* A quiet flow should not keep claiming a share of the refill */
void TokenBucketPolicerPacketQueue::forget_idle_flows( const uint64_t now )
{
    for ( auto it = buckets_.begin(); it != buckets_.end(); ) {
        const bool idle = now - it->second.last_packet_time > idle_ms_;
        if ( idle and it->second.admitted.empty() and not it->second.scheduled ) {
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
    if ( not started_ ) {
        started_ = true;
        last_refill_time_ = now;
        return;
    }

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
            const bool active = now - bucket.last_packet_time <= idle_ms_;
            if ( active and bucket.tokens < bucket_bytes_ ) {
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
            const double give = min( share, room );
            bucket->tokens += give;
            handed_out += give;
            bucket->granted_bytes += give;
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

    /* No tokens: drop it, the policer's only way of saying no */
    if ( bucket.tokens < pkt_bytes ) {
        if ( bucket.admitted.empty() and not bucket.scheduled ) {
            buckets_.erase( it );
        }
        return;
    }

    /* Should never fill; if it does the link behind us is too slow */
    if ( queue_size_in_bytes_ + pkt_bytes > queue_bytes_ ) {
        return;
    }

    bucket.tokens -= pkt_bytes;

    if ( not bucket.scheduled ) {
        scheduled_flows_.push_back( key );
        bucket.active_it = std::prev( scheduled_flows_.end() );
        bucket.scheduled = true;
    }

    bucket.admitted.emplace_back( std::move( p ) );
    bucket.admitted_bytes += pkt_bytes;
    bucket.admitted_total += pkt_bytes;

    queue_size_in_bytes_ += pkt_bytes;
    queue_size_in_packets_++;
}

QueuedPacket TokenBucketPolicerPacketQueue::dequeue( void )
{
    assert( not empty() );

    auto it = buckets_.find( scheduled_flows_.front() );
    assert( it != buckets_.end() );
    Bucket & bucket = it->second;
    assert( not bucket.admitted.empty() );

    QueuedPacket ret = std::move( bucket.admitted.front() );
    bucket.admitted.pop_front();

    const unsigned int pkt_bytes = ret.contents.size();
    bucket.admitted_bytes -= pkt_bytes;
    queue_size_in_bytes_ -= pkt_bytes;
    queue_size_in_packets_--;

    if ( bucket.admitted.empty() ) {
        scheduled_flows_.pop_front();
        bucket.scheduled = false;
        /* Keep the bucket: its token level is the flow's state */
    } else {
        scheduled_flows_.splice( scheduled_flows_.end(), scheduled_flows_,
                                 scheduled_flows_.begin() );
    }

    return ret;
}

bool TokenBucketPolicerPacketQueue::empty( void ) const
{
    return scheduled_flows_.empty();
}

unsigned int TokenBucketPolicerPacketQueue::size_bytes( void ) const
{
    return queue_size_in_bytes_;
}

unsigned int TokenBucketPolicerPacketQueue::size_packets( void ) const
{
    return queue_size_in_packets_;
}

string TokenBucketPolicerPacketQueue::to_string( void ) const
{
    return "token-bucket-policer [rate=" + std::to_string( rate_kbps_ ) +
           "kbps, bytes=" + std::to_string( bucket_bytes_ ) +
           ", idle=" + std::to_string( idle_ms_ ) + "ms]";
}

/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <arpa/inet.h>
#include <cassert>
#include <cstring>
#include <iterator>
#include <linux/if_ether.h>
#include <linux/if_tun.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include "dropping_packet_queue.hh"
#include "per_flow_round_robin_packet_queue.hh"

using namespace std;

unsigned int PerFlowRoundRobinPacketQueue::resolve_byte_limit( const string & args )
{
    const unsigned int byte_arg = DroppingPacketQueue::get_arg( args, "bytes" );
    const unsigned int packet_arg = DroppingPacketQueue::get_arg( args, "packets" );
    if ( byte_arg == 0 and packet_arg == 0 ) {
        return DEFAULT_BYTE_LIMIT;
    }
    return byte_arg;
}

PerFlowRoundRobinPacketQueue::FlowKey PerFlowRoundRobinPacketQueue::extract_flow_key( const QueuedPacket & p )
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

PerFlowRoundRobinPacketQueue::PerFlowRoundRobinPacketQueue( const string & args )
    : packet_limit_( DroppingPacketQueue::get_arg( args, "packets" ) ),
      byte_limit_( resolve_byte_limit( args ) )
{}

bool PerFlowRoundRobinPacketQueue::good_with( const unsigned int size_in_bytes,
                                              const unsigned int size_in_packets ) const
{
    bool ret = true;

    if ( byte_limit_ ) {
        ret &= ( size_in_bytes <= byte_limit_ );
    }

    if ( packet_limit_ ) {
        ret &= ( size_in_packets <= packet_limit_ );
    }

    return ret;
}

bool PerFlowRoundRobinPacketQueue::good( void ) const
{
    return good_with( size_bytes(), size_packets() );
}

void PerFlowRoundRobinPacketQueue::drop_from_longest_flow( void )
{
    assert( not flow_queues_.empty() );

    auto longest = flow_queues_.begin();
    for ( auto it = std::next( flow_queues_.begin() ); it != flow_queues_.end(); ++it ) {
        if ( it->second.bytes > longest->second.bytes ||
             ( it->second.bytes == longest->second.bytes &&
               it->second.packets.size() > longest->second.packets.size() ) ) {
            longest = it;
        }
    }

    assert( not longest->second.packets.empty() );
    const unsigned int dropped_bytes = longest->second.packets.back().contents.size();
    longest->second.packets.pop_back();
    longest->second.bytes -= dropped_bytes;

    queue_size_in_bytes_ -= dropped_bytes;
    queue_size_in_packets_--;

    if ( longest->second.packets.empty() ) {
        active_flows_.erase( longest->second.active_it );
        flow_queues_.erase( longest );
    }
}

void PerFlowRoundRobinPacketQueue::enqueue( QueuedPacket && p )
{
    if ( byte_limit_ > 0 && p.contents.size() > byte_limit_ ) {
        return;
    }

    const FlowKey key = extract_flow_key( p );
    auto [it, inserted] = flow_queues_.emplace( key, FlowQueue {} );
    if ( inserted ) {
        active_flows_.push_back( key );
        it->second.active_it = std::prev( active_flows_.end() );
    }

    const unsigned int pkt_bytes = p.contents.size();
    it->second.packets.emplace_back( std::move( p ) );
    it->second.bytes += pkt_bytes;

    queue_size_in_bytes_ += pkt_bytes;
    queue_size_in_packets_++;

    while ( not good() ) {
        drop_from_longest_flow();
    }

    assert( good() );
}

QueuedPacket PerFlowRoundRobinPacketQueue::dequeue( void )
{
    assert( not empty() );

    auto it = flow_queues_.find( active_flows_.front() );
    assert( it != flow_queues_.end() );
    FlowQueue & fq = it->second;
    assert( not fq.packets.empty() );

    QueuedPacket ret = std::move( fq.packets.front() );
    fq.packets.pop_front();

    const unsigned int pkt_bytes = ret.contents.size();
    fq.bytes -= pkt_bytes;
    queue_size_in_bytes_ -= pkt_bytes;
    queue_size_in_packets_--;

    if ( fq.packets.empty() ) {
        active_flows_.pop_front();
        flow_queues_.erase( it );
    } else {
        active_flows_.splice( active_flows_.end(), active_flows_, active_flows_.begin() );
    }

    assert( good() );

    return ret;
}

bool PerFlowRoundRobinPacketQueue::empty( void ) const
{
    return active_flows_.empty();
}

unsigned int PerFlowRoundRobinPacketQueue::size_bytes( void ) const
{
    return queue_size_in_bytes_;
}

unsigned int PerFlowRoundRobinPacketQueue::size_packets( void ) const
{
    return queue_size_in_packets_;
}

string PerFlowRoundRobinPacketQueue::to_string( void ) const
{
    string ret = "per-flow-round-robin [";

    if ( byte_limit_ ) {
        ret += string( "bytes=" ) + std::to_string( byte_limit_ );
    }

    if ( packet_limit_ ) {
        if ( byte_limit_ ) {
            ret += ", ";
        }

        ret += string( "packets=" ) + std::to_string( packet_limit_ );
    }

    ret += "]";

    return ret;
}

/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <arpa/inet.h>
#include <cstring>
#include <linux/if_ether.h>
#include <linux/if_tun.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include "flow_key.hh"

using namespace std;

FlowKey extract_flow_key( const QueuedPacket & p )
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

/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#ifndef FLOW_KEY_HH
#define FLOW_KEY_HH

#include <compare>
#include <cstdint>

#include "queued_packet.hh"

struct FlowKey
{
    uint32_t src_ip { 0 };
    uint32_t dst_ip { 0 };
    uint16_t src_port { 0 };
    uint16_t dst_port { 0 };
    uint8_t protocol { 0 };

    auto operator<=>( const FlowKey & other ) const = default;
};

FlowKey extract_flow_key( const QueuedPacket & p );

#endif /* FLOW_KEY_HH */

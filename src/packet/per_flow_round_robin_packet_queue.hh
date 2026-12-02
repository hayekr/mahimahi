/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#ifndef PER_FLOW_ROUND_ROBIN_PACKET_QUEUE_HH
#define PER_FLOW_ROUND_ROBIN_PACKET_QUEUE_HH

#include <compare>
#include <cstdint>
#include <deque>
#include <list>
#include <map>
#include <string>

#include "abstract_packet_queue.hh"

class PerFlowRoundRobinPacketQueue : public AbstractPacketQueue
{
private:
    static constexpr unsigned int DEFAULT_BYTE_LIMIT = 100000;

    struct FlowKey
    {
        uint32_t src_ip { 0 };
        uint32_t dst_ip { 0 };
        uint16_t src_port { 0 };
        uint16_t dst_port { 0 };
        uint8_t protocol { 0 };

        auto operator<=>( const FlowKey & other ) const = default;
    };

    struct FlowQueue
    {
        std::deque<QueuedPacket> packets {};
        unsigned int bytes { 0 };
        std::list<FlowKey>::iterator active_it {};
    };

    const unsigned int packet_limit_;
    const unsigned int byte_limit_;
    unsigned int queue_size_in_bytes_ { 0 };
    unsigned int queue_size_in_packets_ { 0 };

    std::map<FlowKey, FlowQueue> flow_queues_ {};
    std::list<FlowKey> active_flows_ {};

    static unsigned int resolve_byte_limit( const std::string & args );
    static FlowKey extract_flow_key( const QueuedPacket & p );

    bool good( void ) const;
    bool good_with( const unsigned int size_in_bytes,
                    const unsigned int size_in_packets ) const;
    void drop_from_longest_flow( void );

public:
    explicit PerFlowRoundRobinPacketQueue( const std::string & args );

    void enqueue( QueuedPacket && p ) override;

    QueuedPacket dequeue( void ) override;

    bool empty( void ) const override;

    std::string to_string( void ) const override;

    unsigned int size_bytes( void ) const override;
    unsigned int size_packets( void ) const override;
};

#endif /* PER_FLOW_ROUND_ROBIN_PACKET_QUEUE_HH */

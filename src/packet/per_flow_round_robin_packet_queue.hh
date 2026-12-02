/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#ifndef PER_FLOW_ROUND_ROBIN_PACKET_QUEUE_HH
#define PER_FLOW_ROUND_ROBIN_PACKET_QUEUE_HH

#include <compare>
#include <cstdint>
#include <map>
#include <queue>
#include <string>

#include "abstract_packet_queue.hh"

class PerFlowRoundRobinPacketQueue : public AbstractPacketQueue {
private:
  struct FlowKey {
    uint32_t src_ip{0};
    uint32_t dst_ip{0};
    uint16_t src_port{0};
    uint16_t dst_port{0};
    uint8_t protocol{0};

    auto operator<=>(const FlowKey &other) const = default;
  };

  const unsigned int packet_limit_;
  const unsigned int byte_limit_;
  unsigned int queue_size_in_bytes_{0};
  unsigned int queue_size_in_packets_{0};

  std::map<FlowKey, std::queue<QueuedPacket>> flow_queues_{};
  std::queue<FlowKey> active_flows_{};

  static FlowKey extract_flow_key(const QueuedPacket &p);

  bool good(void) const;
  bool good_with(const unsigned int size_in_bytes,
                 const unsigned int size_in_packets) const;

public:
  explicit PerFlowRoundRobinPacketQueue(const std::string &args);

  void enqueue(QueuedPacket &&p) override;

  QueuedPacket dequeue(void) override;

  bool empty(void) const override;

  std::string to_string(void) const override;

  unsigned int size_bytes(void) const override;
  unsigned int size_packets(void) const override;
};

#endif /* PER_FLOW_ROUND_ROBIN_PACKET_QUEUE_HH */

/* -*-mode:c++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */

#include <arpa/inet.h>
#include <cassert>
#include <cstring>
#include <linux/if_ether.h>
#include <linux/if_tun.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#include "dropping_packet_queue.hh"
#include "per_flow_round_robin_packet_queue.hh"

using namespace std;

PerFlowRoundRobinPacketQueue::FlowKey
PerFlowRoundRobinPacketQueue::extract_flow_key(const QueuedPacket &p) {
  FlowKey key{};

  if (p.contents.size() < sizeof(tun_pi) + sizeof(iphdr)) {
    return key;
  }

  const char *const data = p.contents.data();

  tun_pi pi{};
  memcpy(&pi, data, sizeof(pi));
  if (ntohs(pi.proto) != ETH_P_IP) {
    return key;
  }

  iphdr ip{};
  memcpy(&ip, data + sizeof(tun_pi), sizeof(ip));
  if (ip.version != 4) {
    return key;
  }

  const size_t ihl = static_cast<size_t>(ip.ihl) * 4;
  if (ihl < sizeof(iphdr) || p.contents.size() < sizeof(tun_pi) + ihl) {
    return key;
  }

  key.protocol = ip.protocol;
  key.src_ip = ntohl(ip.saddr);
  key.dst_ip = ntohl(ip.daddr);

  const bool is_non_fragmented = (ntohs(ip.frag_off) & IP_OFFMASK) == 0;
  if (is_non_fragmented) {
    if (key.protocol == IPPROTO_TCP &&
        p.contents.size() >= sizeof(tun_pi) + ihl + sizeof(tcphdr)) {
      tcphdr tcp{};
      memcpy(&tcp, data + sizeof(tun_pi) + ihl, sizeof(tcp));
      key.src_port = ntohs(tcp.source);
      key.dst_port = ntohs(tcp.dest);
    } else if (key.protocol == IPPROTO_UDP &&
               p.contents.size() >= sizeof(tun_pi) + ihl + sizeof(udphdr)) {
      udphdr udp{};
      memcpy(&udp, data + sizeof(tun_pi) + ihl, sizeof(udp));
      key.src_port = ntohs(udp.source);
      key.dst_port = ntohs(udp.dest);
    }
  }

  return key;
}

PerFlowRoundRobinPacketQueue::PerFlowRoundRobinPacketQueue(const string &args)
    : packet_limit_(DroppingPacketQueue::get_arg(args, "packets")),
      byte_limit_(DroppingPacketQueue::get_arg(args, "bytes")) {}

bool PerFlowRoundRobinPacketQueue::good_with(
    const unsigned int size_in_bytes,
    const unsigned int size_in_packets) const {
  bool ret = true;

  if (byte_limit_) {
    ret &= (size_in_bytes <= byte_limit_);
  }

  if (packet_limit_) {
    ret &= (size_in_packets <= packet_limit_);
  }

  return ret;
}

bool PerFlowRoundRobinPacketQueue::good(void) const {
  return good_with(size_bytes(), size_packets());
}

void PerFlowRoundRobinPacketQueue::enqueue(QueuedPacket &&p) {
  if (not good_with(size_bytes() + p.contents.size(), size_packets() + 1)) {
    return;
  }

  const FlowKey key = extract_flow_key(p);
  auto [it, inserted] = flow_queues_.emplace(key, queue<QueuedPacket>{});
  if (inserted) {
    active_flows_.push(key);
  }

  queue_size_in_bytes_ += p.contents.size();
  queue_size_in_packets_++;
  it->second.emplace(std::move(p));

  assert(good());
}

QueuedPacket PerFlowRoundRobinPacketQueue::dequeue(void) {
  assert(not empty());

  const FlowKey key = active_flows_.front();
  active_flows_.pop();

  auto it = flow_queues_.find(key);
  assert(it != flow_queues_.end());
  assert(not it->second.empty());

  QueuedPacket ret = std::move(it->second.front());
  it->second.pop();

  queue_size_in_bytes_ -= ret.contents.size();
  queue_size_in_packets_--;

  if (it->second.empty()) {
    flow_queues_.erase(it);
  } else {
    active_flows_.push(key);
  }

  assert(good());

  return ret;
}

bool PerFlowRoundRobinPacketQueue::empty(void) const {
  return active_flows_.empty();
}

unsigned int PerFlowRoundRobinPacketQueue::size_bytes(void) const {
  return queue_size_in_bytes_;
}

unsigned int PerFlowRoundRobinPacketQueue::size_packets(void) const {
  return queue_size_in_packets_;
}

string PerFlowRoundRobinPacketQueue::to_string(void) const {
  string ret = "per-flow-round-robin [";

  if (not byte_limit_ and not packet_limit_) {
    ret += "infinite";
  } else {
    if (byte_limit_) {
      ret += string("bytes=") + std::to_string(byte_limit_);
    }

    if (packet_limit_) {
      if (byte_limit_) {
        ret += ", ";
      }

      ret += string("packets=") + std::to_string(packet_limit_);
    }
  }

  ret += "]";

  return ret;
}

AM_CPPFLAGS = -I$(srcdir)/../util $(CXX20_FLAGS)
AM_CXXFLAGS = $(PICKY_CXXFLAGS)

noinst_LIBRARIES = libpacket.a

libpacket_a_SOURCES = packetshell.hh packetshell.cc queued_packet.hh \
                      abstract_packet_queue.hh dropping_packet_queue.hh dropping_packet_queue.cc infinite_packet_queue.hh \
                      drop_tail_packet_queue.hh drop_head_packet_queue.hh \
                      codel_packet_queue.cc codel_packet_queue.hh \
                      pie_packet_queue.cc pie_packet_queue.hh \
                      bindworkaround.hh \
                      flow_key.cc flow_key.hh \
                      per_flow_round_robin_packet_queue.cc per_flow_round_robin_packet_queue.hh \
                      token_bucket_policer_packet_queue.cc token_bucket_policer_packet_queue.hh

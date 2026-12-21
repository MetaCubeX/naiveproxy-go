# QUIC transport

[Architecture](../architecture.md) · [HTTP/3 streams](http.md#http3) · [Upstream QUICHE](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45/src/net/third_party/quiche/src/quiche/quic/core)

The `quic` option connects to the proxy over QUIC v1 with TLS 1.3 and
HTTP/3. The host provides a connected UDP socket. Each read or write
corresponds to one datagram. A blocked UDP path prevents this connection
even if the same server is reachable over TCP.

The client can open another UDP socket to test a different local port.
It keeps the remote IP and port supplied by the host. Each application
tunnel remains a TCP byte stream.

## Session setup

The [pool](../../internal/net/http3/quic_session_pool.go) shares a
connection attempt among concurrent requests in a partition. Canceling
one waiter leaves the other requests in place. The
[direct job](../../internal/net/http3/quic_session_pool_direct_job.go)
resolves the proxy and the [session attempt](../../internal/net/http3/quic_session_attempt.go)
calls the pool's `createSessionAsync`. The [dial worker](../../internal/net/http3/quic_session_pool_io.go)
opens a connected UDP socket through the host dialer. On the network
sequence, `finishCreateSession` checks the result before
`createSessionHelper` takes ownership of the socket. A failed handshake
closes the socket.

A client starts with an empty source connection ID. The pool brings a
connection into service in three steps.

1. [NewClientSession](../../internal/quiche/quic/core/quic_session_pool.go)
   creates the initial packet keys and sets packet size, initial RTT,
   keepalive and confirmation policy. The [client session](../../internal/quiche/quic/core/quic_chromium_client_session.go)
   initializes the [stream ID manager](../../internal/quiche/quic/core/uber_quic_stream_id_manager.go),
   takes ownership of UDP and creates the [CRYPTO stream](../../internal/quiche/quic/core/quic_crypto_client_stream.go).
   The [TLS connection](../../internal/quiche/quic/core/tls_connection.go)
   translates encryption levels and passes secrets, handshake data and
   alerts to the handshaker. The [client connection](../../internal/quiche/quic/core/tls_client_connection.go)
   installs certificate and ticket callbacks. The handshaker then sets
   the groups, key shares and ALPS codepoint. The [packet reader](../../internal/quiche/quic/core/quic_chromium_packet_reader.go)
   has the socket but has yet to start.
2. The pool registers the connection in `allSessions` without a reusable
   alias. [HTTP/3 initialization](../../internal/net/http3/quic_chromium_client_session.go)
   sets the header limit. [Session.Initialize](../../internal/quiche/quic/core/quic_session.go)
   binds the visitor and packet data source, reserves space for 64
   unacknowledged packets and applies the configuration. The client then
   creates the control and QPACK streams. Initialization failure releases
   the connection, registration and configuration handle.
3. The attempt calls `StartReading` before [CryptoConnect](../../internal/quiche/quic/core/quic_chromium_client_session.go).
   It checks cancellation and connection state before activating the
   session for reuse.

The first successful QUIC session on a network must complete its TLS
handshake. A recent QUIC failure for the proxy also requires confirmation.
Otherwise a resumed session can send SETTINGS once early keys are ready.
If `CryptoConnect` is still pending, the handshake or the arrival of
permitted early keys resumes the attempt.

The pool removes the completed job and assigns each waiting request its
own session handle before calling any of them back. A callback can
immediately request another session or cancel another waiter.

## Resumption and early data

The [handshaker](../../internal/quiche/quic/core/tls_client_handshaker.go)
enables extension permutation, sets SNI and ALPN and prepares local
[transport parameters](../../internal/quiche/quic/core/transport_parameters.go)
before looking up the [session cache](../../internal/quiche/quic/core/crypto/quic_client_session_cache.go).
Creating a handshaker or canceling before setup leaves tickets in the
cache. After applying cached state, the client sets its
[ECH policy](tls.md#ech) and trust anchor IDs.

The cache compares the parsed peer parameters to decide whether tickets
can share parameters and application state. A resumed connection takes one
TLS ticket, any available address token and a copy of the parameters for
0-RTT. If tickets arrive before HTTP/3 SETTINGS, the handshaker holds up to
the two most recent tickets until application state is available.

If the server rejects early data, the handshaker notifies the session,
resets the TLS rejection state, disables early data for the cached tickets
and continues the handshake. The [session configuration](../../internal/quiche/quic/core/quic_session_config.go)
checks stream and window limits again. The transport resends eligible data.

Each attempt starts with a copy of the proxy's initial settings and adds
its own RTT and connection options. After confirmation, the session stops
retransmitting handshake data and releases the full configuration.
[SavedConfig](../../internal/quiche/quic/core/quic_session_saved_config.go)
keeps the advertised windows for unidirectional streams and for both
directions of bidirectional stream creation, including whether the peer
supplied each value.

A writable socket with an empty send queue can resume sending immediately
when negotiation finishes outside packet processing. During packet
processing the session defers the flush until it has handled the packet.

## Streams and flow control

The [connection](../../internal/quiche/quic/core/quic_connection.go) owns
packet processing, encryption levels and timers. The
[session](../../internal/quiche/quic/core/quic_session.go) owns stream
lifetime, connection events and send scheduling. The
[request queue](../../internal/quiche/quic/core/quic_chromium_client_session.go)
assigns bidirectional streams in order as credit becomes available. Each
[request](../../internal/net/http3/quic_chromium_client_session_stream_request.go)
receives its stream handle on the network sequence. An immediate grant
returns directly. For a queued grant the success callback runs before the
session selects another request, so it can cancel a later request. Session
shutdown posts failure callbacks, which remain cancellable until they run.

[HTTP/3 GOAWAY](http.md#goaway) prevents new streams. A request waiting
for an ID can remain queued until cancellation or closure.

| Component | Behavior |
| --- | --- |
| [Datagram reader](../../internal/quiche/quic/core/quic_chromium_packet_reader.go) | Accepts up to 1472 bytes, reading one extra byte to detect oversized input. Ignores empty and oversized datagrams. |
| [Coalesced input](../../internal/quiche/quic/core/quic_connection_receive.go) | Checks subsequent headers and destination IDs, then queues copies of valid packets. Serializes pending frames before processing another packet or retrying decryption. |
| [Packet creator](../../internal/quiche/quic/core/quic_packet_creator.go) | Starts at 1250 bytes, reduced by 20 for a local IPv6 address. Applies smaller peer limits and reserves STREAM header space before combining adjacent bytes. |
| [Coalescing](../../internal/quiche/quic/core/quic_coalesced_packet.go) | Allows one packet per encryption level in a datagram, including after TLS completion until QUIC confirmation. The outermost flush commits the batch. |
| [Stream reassembly](../../internal/quiche/quic/core/quic_stream_sequencer_buffer.go) | Allocates 8 KiB blocks on demand. HTTP/3 can parse contiguous bytes before application consumption restores credit. |
| [Flow control](../../internal/quiche/quic/core/quic_flow_controller.go) | Receive windows start at 15 MiB per connection and 6 MiB per stream. Autotuning caps them at 128 MiB and 64 MiB respectively. |

The [connection configuration](../../internal/quiche/quic/core/quic_connection_config.go)
tracks the peer's UDP payload limit separately from its DATAGRAM frame
limit. QUICHE caps the latter at 65535 bytes. These transport capabilities
do not provide UDP destination forwarding.

## Packet scheduling and recovery

The [sent packet manager](../../internal/quiche/quic/core/quic_sent_packet_manager.go)
tracks acknowledgments, RTT, loss and probe timeouts for each packet number
space. CUBIC, proportional rate reduction, congestion windows and socket
backpressure govern sending. Retransmissions track outstanding byte ranges
and FIN separately. Incoming ACKs retain ECN counts, but the CUBIC sender
does not enable ECT(0) or ECT(1), so those counts leave its window unchanged.

### Flushing a batch

A [packet flusher](../../internal/quiche/quic/core/quic_connection_flusher.go)
remembers the entry encryption level, serializes existing frames before a
level change and restores the original level on exit. Each packet number
space has its own [ACK write](../../internal/quiche/quic/core/quic_connection_write.go)
scope. With 1-RTT as the default, a Handshake ACK is serialized first.
A 1-RTT ACK can still share its packet with later frames. Already serialized
ACK-only packets count when deciding whether to append window updates.

For retransmission, the session checks which frames still need delivery,
skipping acknowledged or deleted streams. Before the outer flush it can
add eligible data from higher packet number spaces. This allows a pending
1-RTT ACK to share a packet with retransmitted STREAM data. The
[packet creator](../../internal/quiche/quic/core/quic_packet_creator.go)
retains the transmission type across packet boundaries until the outer
flusher finishes.

The [HTTP/3 session](../../internal/quiche/quic/core/quic_spdy_session.go)
flushes the QPACK decoder stream when writing ordinary streams or control
frames and when servicing the ACK timer. When writable, the order is ACK,
decoder instructions, then other data or control frames. The decoder
stream observes flow control. A pending socket write retains its buffer.
Stream resets use the same session callback as other control frames.

When the [packet flusher](../../internal/quiche/quic/core/quic_packet_flusher.go)
finishes a stream write, it removes the completed entry before notifying
the HTTP/3 handle. The callback runs on the current network task and may
immediately write again or reset the stream. A blocked writer keeps the
unfinished entry until it can resume.

### Probes and close packets

The [probe timeout](../../internal/quiche/quic/core/quic_connection_timeouts.go)
skips one packet number, tries new data and then selects unacknowledged
frames. If no packet has been sent and no data remains, it sends PING.
A blocked probe waits in the [write queue](../../internal/quiche/quic/core/quic_connection_write.go)
behind earlier asynchronous writes.

When closing, the connection creates packets for available key levels.
An ACK that does not fit triggers a flush before another attempt. Following
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000#section-10.2.3), 0-RTT
packets carry no ACK. Initial and Handshake packets encode application
errors as a generic `APPLICATION_ERROR` without details. The 1-RTT packet
retains the application error.

Coalescing can require a second serialization pass to pad an Initial
packet. An ACK with many disjoint ranges can be truncated on the first
pass, leaving insufficient space on the second pass.

## Local port migration

[Path probing](../../internal/quiche/quic/core/quic_chromium_client_session_path.go)
calls the host UDP dialer again with the already resolved endpoint. It
does not repeat DNS or change the remote address. A preferred address
advertised by the server can trigger probing only if it matches that
endpoint exactly. After handshake confirmation a degrading path can
trigger probing when the server permits migration.

A candidate must keep the original local IP and peer address and use a
different local port. If the host socket cannot report usable addresses,
the client skips the probe. A session keeps at most five accepted readers
including the original. A candidate under validation does not count yet.

The [path validator](../../internal/quiche/quic/core/quic_path_validator.go)
accepts a matching response only from the current candidate and retries
at most twice. A failed probe leaves ordinary traffic on the current path.
Two cases differ from the pinned upstream transport to keep the current
connection usable.

- A PATH_RESPONSE followed by PATH_CHALLENGE in the same packet can leave
  the new writer temporarily blocked. The [receive path](../../internal/quiche/quic/core/quic_connection_receive.go)
  retains the first challenge and attempts one reply when the writer
  unblocks. Changing writers or closing drops the pending reply.
- If both connection IDs retire together and the peer supplies one
  replacement, the main path gets it. When ID management is enabled the
  client drops a candidate without a usable ID and keeps the main path.

## Host I/O and shutdown

Each connected UDP socket has one [read worker](../../internal/quiche/quic/core/quic_chromium_packet_reader_io.go)
and one [write worker](../../internal/quiche/quic/core/quic_chromium_packet_writer_io.go).
They use the dialer's `net.Conn` directly, including when it wraps another
transport. Each call handles one datagram. Blocking I/O runs outside the
client queue, which owns packet processing, congestion control and timers.

The read worker can hold up to 32 datagrams, including the one being
processed. The [packet reader](../../internal/quiche/quic/core/quic_chromium_packet_reader.go)
yields after 32 synchronous reads or 2 ms so other tasks can run.
When a stream write spans multiple packets, the
[writer](../../internal/quiche/quic/core/quic_chromium_packet_writer.go)
can hand off up to 20 datagrams in order. It never waits for more
application data to fill a batch. A blocked write prevents another
submission. If the socket runs out of buffer space, the retry starts
at the failed datagram and reuses its original ciphertext.

The [QUIC alarm multiplexer](../../internal/quiche/quic/core/quic_connection_alarms.go)
keeps separate alarms for immediate and future work. Each
[alarm](../../internal/quiche/quic/core/quic_chromium_alarm_factory.go)
runs on the network sequence and checks its deadline again before firing.
The multiplexer collects due slots and processes them in deadline order.
Connection ID retirement and socket retries have independent timers.

The first shutdown error cancels pending probe dials and closes owned
sockets. Each reader closes its socket. Cancellation during the handshake
can close silently. A fallback timer can close the current socket if a
close packet is blocked. Both paths share the same close operation.

The network sequence releases the session before waiting for host I/O
to finish. A [probe dial](../../internal/quiche/quic/core/quic_chromium_client_session_path.go)
hands its result to the session for processing on the next turn. If
cancellation wins, the dialing goroutine closes the late socket. That
cleanup can finish after `Client.Close`.

[Interoperability tests](../../internal/quiche/quic/core/quic_interop_test.go)
cover handshakes, stream resets, ticket resumption and key updates with an
independent peer. The [upstream checks](../../tools/README.md#upstream-comparisons)
compare transport parameters, frames, congestion control and recovery.

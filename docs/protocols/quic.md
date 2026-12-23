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

The [pool](../../internal/net/quic/quic_session_pool.go) shares a
connection attempt among concurrent requests in a partition. Canceling
one waiter leaves the other requests in place. The
[direct job](../../internal/net/quic/quic_session_pool_direct_job.go)
resolves the proxy and the [session attempt](../../internal/net/quic/quic_session_attempt.go)
calls the pool's `createSessionAsync`. The
[dial worker](../../internal/net/quic/quic_session_pool_io.go)
opens a connected UDP socket through the host dialer. On the network
sequence, `finishCreateSession` checks the result before
`createSessionHelper` takes ownership of the socket. A failed handshake
closes the socket.

The pool copies the [QUIC parameters](../../internal/net/quic/quic_context.go)
when the HTTP session starts. Chromium adds 100 bytes to the packet
limit for proxy sessions. [NaiveProxy](../../internal/net/tools/naive/naive_proxy_bin.go)
sets that allowance to zero before creating the pool. The initial limit
is 1250 bytes on IPv4 and 1230 bytes on IPv6.

A client starts with an empty source connection ID. The pool brings a
connection into service in three steps.

1. [createSessionHelper](../../internal/net/quic/quic_session_pool.go)
   uses the network sequence's QUICHE generator to draw a fresh destination
   ID from the secure source. Only non-cryptographic choices such as frame
   splitting share the sequence's xoshiro256++ state. The pool calls
   [NewConnection](../../internal/quiche/quic/core/quic_connection.go) to
   install the initial keys. It sets the packet size, initial RTT, keepalive
   and confirmation policy for this attempt. The [client session](../../internal/net/quic/quic_chromium_client_session.go)
   initializes the [stream ID manager](../../internal/quiche/quic/core/uber_quic_stream_id_manager.go),
   takes ownership of UDP and creates the [CRYPTO stream](../../internal/quiche/quic/core/quic_crypto_client_stream.go).
   The [TLS connection](../../internal/quiche/quic/core/tls_connection.go)
   translates encryption levels and passes secrets, handshake data and
   alerts to the handshaker. The [TLS context](../../internal/quiche/quic/core/tls_client_connection.go)
   supplies the certificate and ticket callbacks. Each handshake has its own
   [verification context](../../internal/quiche/quic/core/crypto/proof_verifier.go)
   and server ID. The handshaker installs the partition's groups, key shares
   and ALPS codepoint on the new SSL. The [packet reader](../../internal/quiche/quic/core/quic_chromium_packet_reader.go)
   has the socket but has yet to start.
2. The pool registers the connection in `allSessions` without a reusable
   alias. [HTTP/3 initialization](../../internal/net/quic/quic_chromium_client_session.go)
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

The connect job transfers the session handle and stream handle to the
[proxy socket](../../internal/net/http/quic_proxy_client_socket.go).
Closing the socket resets its stream before releasing both handles.
Canceling a request that already owns a stream also resets that stream.
Releasing a [stream handle](../../internal/net/quic/quic_chromium_client_stream.go)
alone detaches the callbacks. GOAWAY rejects new requests and detaches
the rejected streams' handles. Their decoders remain alive until the
transport closes those streams. Connection shutdown detaches all remaining
session handles before failing requests waiting
for stream credit. A transport failure posts pool removal after the stream
callbacks. An explicit pool shutdown removes each session immediately,
then waits for socket cleanup outside the network sequence.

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
[request queue](../../internal/net/quic/quic_chromium_client_session.go)
assigns bidirectional streams in order as credit becomes available. The
client constructs the [HTTP/3 stream](../../internal/quiche/quic/core/quic_spdy_stream.go)
and its decoder before activating the stream. Each outgoing
[request](../../internal/net/quic/quic_chromium_client_session_stream_request.go)
then receives a handle with the time spent waiting for stream credit.
An immediate grant returns directly with zero wait time. For a queued
grant the success callback runs before the session selects another
request, so it can cancel a later request. Session shutdown posts failure
callbacks, which remain cancellable until they run.

[HTTP/3 GOAWAY](http.md#goaway) prevents new streams. A request waiting
for an ID can remain queued until cancellation or closure.

| Component | Behavior |
| --- | --- |
| [Datagram reader](../../internal/quiche/quic/core/quic_chromium_packet_reader.go) | Advertises 1472 bytes. Skips empty datagrams and reports truncation as a read error. |
| [Coalesced input](../../internal/quiche/quic/core/quic_connection_receive.go) | Checks subsequent headers and destination IDs, then queues copies of valid packets. Serializes pending frames before processing another packet or retrying decryption. |
| [Frame reader](../../internal/quiche/quic/core/quic_framer_read.go) and [writer](../../internal/quiche/quic/core/quic_framer_write.go) | Translate between IETF wire codes and QUICHE frame types. A transport error reports the original wire code, including STREAM flags. |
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

A [scoped encryption level](../../internal/quiche/quic/core/quic_connection_flusher.go)
restores the previous level on exit. The connection serializes existing
frames before each level change. Each packet number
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
flusher finishes. The creator hands off one serialized packet at a time.
`ShouldGeneratePacket` asks `CanWrite` about pacing and writer capacity.
The [Go writer](../../internal/quiche/quic/core/quic_chromium_packet_writer_io.go)
keeps one datagram in its scratch buffer. It allocates a batch only when
the creator requests another write location. A full batch holds back
retransmittable frames until write completion. ACK and PATH_RESPONSE can
still enter the buffered packet queue. The outer scope calls `FlushPackets`
after coalescing and before notifying the handshake or updating the
retransmission alarm. Submission hands the datagrams to the socket worker.
The network sequence can continue while the host is writing.

After coalescing, the connection sets the temporary packet length to the
remaining datagram space, if the next header can fit. It uses the resulting
limit when estimating how many packets can be in flight and choosing the
next packet number width.

The [HTTP/3 session](../../internal/quiche/quic/core/quic_spdy_session.go)
flushes the QPACK decoder stream when writing ordinary streams or control
frames and when servicing the ACK timer. When writable, the order is ACK,
decoder instructions, then other data or control frames. The decoder
stream observes flow control. A pending socket write retains its buffer.
Stream resets use the same session callback as other control frames.

[QuicStream](../../internal/quiche/quic/core/quic_stream.go)
tries to send new data immediately. A [packet flusher](../../internal/quiche/quic/core/quic_connection_flusher.go)
lets several writes share a datagram. The [session](../../internal/quiche/quic/core/quic_session.go)
resumes blocked streams in priority order after retransmissions and
control frames. When the stream buffer empties, the HTTP/3 handle can
complete a pending write on the current network task. A callback can
write again or reset the stream before returning.

### Probes and close packets

The [probe timeout](../../internal/quiche/quic/core/quic_connection_timeouts.go)
skips one packet number, tries new data and then selects unacknowledged
frames. If no packet has been sent and no data remains, it sends PING.
A blocked PTO probe waits in the [write queue](../../internal/quiche/quic/core/quic_connection_write.go)
behind earlier asynchronous writes.

QUICHE v154 defers new STREAM data during a probe until the handshake is
confirmed. This client also defers lost 0-RTT STREAM data when a probe is
due and the client Finished is buffered or unacknowledged. Otherwise a
full congestion window after Retry can leave every probe carrying 1-RTT
data that the peer cannot acknowledge. The existing CRYPTO paths send or
retransmit Finished, including when a blocked write completes later.

Before it opens a stream near the idle deadline, the client can also
test liveness with a padded PATH_CHALLENGE. It skips this probe when the
writer is busy. An authenticated packet lets queued stream requests resume.

For a local error that calls for a reply, the [connection](../../internal/quiche/quic/core/quic_connection.go)
serializes the close at each available key level before notifying the
session. It can bundle pending QPACK instructions with the close. The
same writer submits any datagrams it already accepted followed by the
close, in order. A blocked writer drops unsent close datagrams and
keeps ownership of the write in progress. The client never replies to a
peer's close.
An ACK that does not fit triggers a flush before another attempt. Following
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000#section-10.2.3), 0-RTT
packets carry no ACK. Initial and Handshake packets encode application
errors as a generic `APPLICATION_ERROR` without details. The 1-RTT packet
retains the application error.

Coalescing can require a second serialization pass to pad an Initial
packet. An ACK with many disjoint ranges can be truncated on the first
pass, leaving insufficient space on the second pass.

The [packet creator](../../internal/quiche/quic/core/quic_packet_creator.go)
can send the beginning and end of a large ClientHello in the first
Initial. If a batch ends mid-flight, it resumes at the first unsent byte
in the middle. A Retry can combine the lost ranges again. The session
accounts for the retransmitted suffix separately so it stays out of the
next retransmission.

## Local port migration

[Path probing](../../internal/quiche/quic/core/quic_chromium_client_session_path.go)
uses the pool's [dial worker](../../internal/net/quic/quic_session_pool_io.go)
with the original resolved endpoint. Probing keeps the remote address and
skips DNS. A preferred address
advertised by the server can trigger probing only if it matches that
endpoint exactly. After handshake confirmation a degrading path can
trigger probing when the server permits migration.

Each received packet records its socket. If the TLS keys arrive later,
path validation and stateless reset checks still use the original socket.
The [connection](../../internal/quiche/quic/core/quic_connection_path.go)
keeps the connection IDs and reset token of each path separate. A probe
uses the full packet size even while the connection is assembling a smaller
coalesced packet.

A candidate must keep the original local IP and peer address and use a
different local port. If the host socket cannot report usable addresses,
the client skips the probe. A session keeps at most five accepted readers
including the original. A candidate under validation does not count yet.

The [path validator](../../internal/quiche/quic/core/quic_path_validator.go)
accepts a matching response only for a challenge from the current probe
and retries at most twice. A reply can arrive while the host still owns
the challenge buffer. The [probe writer's completion](../../internal/quiche/quic/core/quic_chromium_client_session_io.go)
then resumes that validation directly. After migration, the network
sequence posts the first write to the new socket. The callback belongs
to that socket and cannot unblock a later migration. A failed probe
leaves traffic on the current path.

A MAX_STREAMS frame can grant an application write before a PATH_RESPONSE
in the same packet changes the path. [Changing writers](../../internal/quiche/quic/core/quic_connection.go)
submits the old writer's batch once, including its last completed datagram.
The outer receive callback then releases its scope without resubmitting
those packets.

The client handles two additional cases to keep the connection usable.

- A PATH_RESPONSE followed by PATH_CHALLENGE in the same packet can leave
  the new writer temporarily blocked. The [connection](../../internal/quiche/quic/core/quic_connection_path.go)
  retains the first challenge until the posted write confirms that this
  socket still owns the path. The response enters the connection's packet
  queue before the writer unblocks. The regular write loop sends it ahead
  of new stream data and skips the fallback PING. Closing or replacing the
  socket before the posted write discards the challenge.
- If both connection IDs retire together and the peer supplies one
  replacement, the main path gets it. When ID management is enabled the
  client drops a candidate without a usable ID and keeps the main path.

## Host I/O and shutdown

Each connected UDP socket has one [read worker](../../internal/quiche/quic/core/quic_chromium_packet_reader_io.go)
and one [write worker](../../internal/quiche/quic/core/quic_chromium_packet_writer_io.go).
They use the dialer's `net.Conn` directly, including when it wraps another
transport. Each call handles one datagram. Blocking I/O runs outside the
client queue, which owns packet processing, congestion control and timers.

Naive enables `QuicUseReadMultiple`. As in Chromium’s `ReadMultipleEmulator`,
the [packet reader](../../internal/quiche/quic/core/quic_chromium_packet_reader.go)
receives one datagram per batch. The worker can hold up to 32 datagrams,
including the one being processed. It reads one byte beyond Chromium’s
1473-byte buffer size to detect silent truncation. A truncated datagram
ends reading on that socket. If a read returns a complete datagram and
another error, the worker queues them in that order.

The first completion after a wait starts a fresh budget. After processing
each datagram, including an empty one, the reader yields if it has handled
more than 32 datagrams or spent more than 2 ms. A nested read cannot
overtake a pending batch. Each socket keeps its own results until the
network sequence dispatches them. During migration,
a reader that yields gives the other paths a turn.

When a stream or handshake write spans multiple packets, the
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
Connection ID retirement, path validation and socket retries have
independent timers. Each timer invokes its own callback. Socket
completions only dispatch ready reads and writes. An ignored datagram
does not cause a pending ACK to be sent before its alarm.
The [session](../../internal/quiche/quic/core/quic_session.go) also schedules
its own alarm to release closed streams after the current task. This lets
callbacks finish using the streams even when no more datagrams arrive.

The first shutdown error immediately removes the session from the pool's
active entries and closes its streams. Destruction waits for the current
callback to return. The [I/O binding](../../internal/quiche/quic/core/quic_session_io.go)
cancels pending probe dials. Only a batch submitted during teardown gets
a bounded wait off the network sequence. Closing the socket interrupts
an earlier blocked write. A fallback timer covers transports that ignore
write deadlines. Cancellation during the handshake can close silently.

The network sequence releases the session before waiting for host I/O
to finish. A [probe dial](../../internal/net/quic/quic_session_pool_io.go)
hands its result to the session on the next turn. If cancellation wins,
the pool closes the late socket outside the network sequence. That
cleanup can finish after `Client.Close`.

[Interoperability tests](../../internal/quiche/quic/core/quic_interop_test.go)
cover handshakes, stream resets, ticket resumption and key updates with an
independent peer. The [upstream checks](../../tools/README.md#upstream-comparisons)
compare transport parameters, frames, congestion control and recovery.

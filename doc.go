// Package naiveproxy opens TCP tunnels through a NaiveProxy server.
// It implements the Naive outbound used by Mihomo and can also be used
// directly by Go applications.
//
// Create a [Client] with [NewClient] and reuse it for concurrent calls to
// [Client.DialContext]. Each call returns a [net.Conn] for one destination.
// Close each tunnel when finished and call [Client.Close] at shutdown.
//
// The caller supplies the proxy resolver and [Dialer] in [Config].
// HTTPS (the default) and cleartext HTTP use TCP to reach the proxy.
// QUIC uses a connected UDP socket to carry HTTP/3. All three protocols
// send destination names to the proxy in CONNECT requests.
//
// HTTPS and QUIC verify the proxy with the embedded Chrome Root Store
// unless the caller supplies a PEM bundle. Setting Config.ResolveECH
// requires Encrypted ClientHello for the proxy connection.
package naiveproxy

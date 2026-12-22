package core

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"testing"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

func TestTransportParameters(t *testing.T) {
	var rc referenceCases
	add := func(data []byte) {
		for _, perspective := range []Perspective{IsServer, IsClient} {
			_, err := ParseTransportParameters(perspective, data)
			rc.check(fmt.Sprint("P ", bit(perspective == IsServer), " ", hexStr(data)), bit(err == nil))
		}
	}
	rng := rand.New(rand.NewSource(20365))
	add(nil)
	add([]byte{0x40})
	for _, id := range append(knownParameterIDs[:], 27, 0xa1, 0x7fff, maxVarInt) {
		for _, v := range []uint64{0, 1, 2, 3, 20, 21, 24, 25, 1199, 1200, 16383, 16384, 25000, 25001, maxVarInt} {
			buf := make([]byte, 24)
			w := newWriter(buf)
			if !writeIntegerTLV(&w, id, v) {
				t.Fatal(id)
			}
			add(w.Data())
			add(bytes.Repeat(w.Data(), 2))
		}
		for _, size := range []int{0, 1, 2, 3, 4, 5, 8, 9, 12, 16, 20, 21, 42, 49, 58} {
			value := make([]byte, size)
			rng.Read(value)
			if size >= 41 {
				value[24] = byte(size - 41)
			}
			b := WriteVarInt(nil, uint64(id))
			b = append(WriteVarInt(b, uint64(len(value))), value...)
			add(b)
			add(bytes.Repeat(b, 2))
		}
	}
	q := NewQuicheRandom(rng)
	// Preserve the reference corpus's fixed seed prefix.
	if err := q.initializeXoshiro256(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		p := newTransportParameters([]Perspective{IsServer, IsClient}[i%2])
		cid := connectionID("abcdefgh")
		p.initialSourceConnectionID = &cid
		p.disableActiveMigration = i%3 == 0
		p.reliableStreamReset = i%5 == 0
		p.customParameters = parameterMap{0x7fff: []byte("abc")}
		p.versionInformation = &versionInformation{1, []uint32{1, 7, 9}}
		p.googleConnectionOptions = []uint32{112, 198}
		p.initialMaxStreamsBidi.value = 321
		p.initialMaxStreamDataUni.value = 1234
		p.discardLength = int32(i)
		p.sconeSupported = true
		if p.perspective == IsServer {
			p.originalDestinationConnectionID = &cid
			p.retrySourceConnectionID = &cid
			p.statelessResetToken = bytes.Repeat([]byte{0x56}, 16)
			p.preferredAddress = &preferredAddress{connectionID: cid, ipv4Port: 443}
		} else {
			p.debuggingSNI = []byte("example.test")
			p.googleHandshakeMessage = []byte("hello")
		}
		if !p.Equal(p.Clone()) {
			t.Fatal("copy changed populated transport parameters", i)
		}
		long, err := serializeTransportParameters(p, q)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseTransportParameters(p.perspective, long)
		if err != nil {
			t.Fatal(err)
		}
		degreaseTransportParameters(back)
		if !p.Equal(back) {
			t.Fatalf("round trip failed %#v", back)
		}
		add(long)

		// Both flat_hash_map and Go maps have unspecified iteration order.
		// For fixed-offset mutations, leave only GREASE in the shuffled map
		// and append the same custom parameter at a reproducible position.
		p.customParameters = nil
		long, err = serializeTransportParameters(p, q)
		if err != nil {
			t.Fatal(err)
		}
		long = append(WriteVarInt(long, 0x7fff), 3, 'a', 'b', 'c')
		for j := 0; j < 20; j++ {
			m := bytes.Clone(long)
			m[rng.Intn(len(m))] ^= 1 << rng.Intn(8)
			add(m)
		}
		for j := 0; j < len(long); j += 13 {
			add(long[:j])
		}
	}
	rc.run(t, "1e3d4debddbfc41c0bf6af6a2ea99c8ffdae5dcf8ec979a78cbc7f22a1a86120")
}

func TestTransportParameterRandomOrder(t *testing.T) {
	// CID, GREASE ID and empty value, then the four xoshiro256++ seed
	// words. A second handshake must not seed the sequence again.
	entropy := append([]byte("firstCID"), make([]byte, 16)...)
	for i := byte(1); i <= 4; i++ {
		entropy = append(entropy, i, 0, 0, 0, 0, 0, 0, 0)
	}
	entropy = append(entropy, make([]byte, 16)...)
	source := bytes.NewReader(entropy)
	random := NewQuicheRandom(source)
	id, err := CreateRandomConnectionID(random)
	if err != nil || id != "firstCID" || source.Len() != len(entropy)-8 {
		t.Fatalf("first connection ID %q, remaining %d, err %v", string(id), source.Len(), err)
	}
	params := newTransportParameters(IsClient)
	for i := 1; i >= 0; i-- {
		if _, err := serializeTransportParameters(params, random); err != nil {
			t.Fatal(err)
		}
		if source.Len() != i*16 {
			t.Fatalf("remaining entropy %d, want %d", source.Len(), i*16)
		}
	}

	// Never use a partial seed or consume the next handshake's first draw.
	seedEnd := len(entropy) - 16
	source.Reset(entropy[8 : seedEnd-1])
	random = NewQuicheRandom(source)
	if _, err := serializeTransportParameters(params, random); err != io.ErrUnexpectedEOF {
		t.Fatalf("short seed returned %v", err)
	}
	source.Reset(entropy[8:seedEnd])
	if _, err := serializeTransportParameters(params, random); err != nil || source.Len() != 0 {
		t.Fatalf("retry with fresh seed left %d bytes, err %v", source.Len(), err)
	}
}

func TestProxyTransportParameters(t *testing.T) {
	// ClientHello transport_parameters from the pinned AArch64 Naive binary
	// using "quic://" with a fresh cache. Ignore both GREASE placeholders.
	captured := unhex(t, "060480600000200480010000030245c00f000104800075300504806000007128044f524947070480600000040480f0000008024064d5169d8238ad9d8909cb48952b94eb09002f09024067110c000000017a4ada8a00000001")
	want, err := ParseTransportParameters(IsClient, captured)
	if err != nil {
		t.Fatal(err)
	}
	degreaseTransportParameters(want)
	q := NewQuicheRandom(rand.New(rand.NewSource(49)))
	for i := 0; i < 200; i++ {
		s := &Session{}
		s.framer = newQuicFramer()
		s.packetCreator.random = q
		config := testQuicConfig()
		config.AddConnectionOptionsToSend([]uint32{MakeQuicTag('O', 'R', 'I', 'G')})
		s.constructSession(&config, expectedUnidirectionalStaticStreams)
		s.cryptoStream.session = s
		b, ok := s.cryptoStream.setTransportParameters(new(bssl.Config))
		if !ok {
			t.Fatal("failed to set transport parameters")
		}
		p, err := ParseTransportParameters(IsClient, b)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.customParameters) != 1 || len(p.versionInformation.otherVersions) != 2 {
			t.Fatal("GREASE omitted")
		}
		degreaseTransportParameters(p)
		for _, id := range knownParameterIDs {
			if actual := p.integer(id); actual != nil && *actual != *want.integer(id) {
				t.Errorf("%x %#v vs %#v", id, *actual, *want.integer(id))
			}
		}
		if len(p.customParameters) != 0 || len(p.versionInformation.otherVersions) != 1 || p.versionInformation.otherVersions[0] != 1 || p.versionInformation.chosenVersion != 1 ||
			p.initialSourceConnectionID == nil || *p.initialSourceConnectionID != "" ||
			len(p.googleConnectionOptions) != 1 || p.googleConnectionOptions[0] != want.googleConnectionOptions[0] {
			t.Fatalf("other values %#v", p)
		}
	}
}

func TestValidateConnectionIDs(t *testing.T) {
	c := testQuicConfig()
	server, orig, retry := connectionID("server"), connectionID("origin"), connectionID("retry")
	c.receivedInitialSourceConnectionID = &server
	c.receivedOriginalDestinationConnectionID = &orig
	conn := quicConnection{framer: newQuicFramer(), originalDestinationConnectionID: &orig}
	conn.defaultPath.serverConnectionID = server
	if !conn.validateConfigConnectionIDs(&c) {
		t.Fatal(conn.err)
	}
	conn.retrySourceConnectionID = &retry
	if conn.validateConfigConnectionIDs(&c) || conn.err == nil {
		t.Fatal("missing retry not detected")
	}
	conn.err = nil
	c.receivedRetrySourceConnectionID = &retry
	if !conn.validateConfigConnectionIDs(&c) {
		t.Fatal(conn.err)
	}
	conn.retrySourceConnectionID = nil
	if conn.validateConfigConnectionIDs(&c) || conn.err == nil {
		t.Fatal("unexpected retry not detected")
	}
	conn.err = nil
	conn.originalDestinationConnectionID, conn.retrySourceConnectionID = &retry, &retry
	if conn.validateConfigConnectionIDs(&c) || conn.err == nil {
		t.Fatal("wrong original destination not detected")
	}
}

func TestTransportParametersCopy(t *testing.T) {
	p := newTransportParameters(IsServer)
	p.versionInformation = &versionInformation{1, []uint32{1, 2}}
	dest, src, retry, delay := connectionID("dest"), connectionID("src"), connectionID("retry"), uint64(1)
	p.originalDestinationConnectionID = &dest
	p.initialSourceConnectionID = &src
	p.retrySourceConnectionID = &retry
	p.statelessResetToken = []byte("0123456789abcdef")
	p.minAckDelayUSDraft10 = &delay
	p.preferredAddress = &preferredAddress{ipv4Port: 443}
	p.googleHandshakeMessage = []byte{}
	p.debuggingSNI = []byte{'a'}
	p.googleConnectionOptions = []uint32{4}
	p.customParameters = parameterMap{88: {7}}
	q := p.Clone().(*transportParameters)
	if !p.Equal(q) || q.googleHandshakeMessage == nil {
		t.Fatal("copy changed transport parameters")
	}
	q.versionInformation.otherVersions[0] = 7
	*q.originalDestinationConnectionID = "other"
	*q.initialSourceConnectionID = "other"
	*q.retrySourceConnectionID = "other"
	q.statelessResetToken[0]++
	*q.minAckDelayUSDraft10++
	q.preferredAddress.ipv4Port++
	q.debuggingSNI[0]++
	q.googleConnectionOptions[0]++
	q.customParameters[88][0]++
	q.customParameters[89] = nil
	if p.versionInformation.otherVersions[0] != 1 || *p.originalDestinationConnectionID != "dest" ||
		*p.initialSourceConnectionID != "src" || *p.retrySourceConnectionID != "retry" ||
		p.statelessResetToken[0] != '0' || *p.minAckDelayUSDraft10 != 1 || p.preferredAddress.ipv4Port != 443 ||
		p.debuggingSNI[0] != 'a' || p.googleConnectionOptions[0] != 4 || p.customParameters[88][0] != 7 ||
		len(p.customParameters) != 1 || p.Equal(q) {
		t.Fatal("shared mutable parameter storage")
	}
	p.googleConnectionOptions = []uint32{}
	q = p.Clone().(*transportParameters)
	if q.googleConnectionOptions == nil || !p.Equal(q) {
		t.Fatal("lost present empty options")
	}
}

func TestTransportParametersEqual(t *testing.T) {
	var rc referenceCases
	test := func(a, b []byte) {
		x, ex := ParseTransportParameters(IsServer, a)
		y, ey := ParseTransportParameters(IsServer, b)
		rc.check("E "+hexStr(a)+" "+hexStr(b), bit(ex == nil && ey == nil && x.Equal(y)))
	}
	rng := rand.New(rand.NewSource(125))
	q := NewQuicheRandom(rng)
	// Preserve the reference corpus's fixed seed prefix.
	if err := q.initializeXoshiro256(); err != nil {
		t.Fatal(err)
	}
	for _, id := range knownParameterIDs {
		x := newTransportParameters(IsServer).integer(id)
		if x == nil {
			continue
		}
		var buf [24]byte
		w := newWriter(buf[:])
		if !writeIntegerTLV(&w, id, x.defaultValue) {
			t.Fatal(id)
		}
		test(w.Data(), nil)
	}
	for i := 0; i < 240; i++ {
		a := newTransportParameters(IsServer)
		a.initialMaxStreamsUni.value = uint64(1 + i)
		a.versionInformation = &versionInformation{1, []uint32{1, 3, 7}}
		a.googleConnectionOptions = []uint32{42, 522}
		id := connectionID("a server")
		a.initialSourceConnectionID = &id
		a.preferredAddress = &preferredAddress{connectionID: "abcdefgh", ipv4Port: uint16(i + 1)}
		wire, err := serializeTransportParameters(a, q)
		if err != nil {
			t.Fatal(err)
		}
		test(wire, wire)
		test(wire, nil)
		var permuted [][]byte
		r := newReader(wire)
		for !r.IsDoneReading() {
			start := r.Pos()
			var tag, size uint64
			if !r.ReadVarInt62(&tag) || !r.ReadVarInt62(&size) || !r.Seek(int(size)) {
				t.Fatal("bad encoding")
			}
			permuted = append(permuted, wire[start:r.Pos()])
		}
		rng.Shuffle(len(permuted), func(i, j int) { permuted[i], permuted[j] = permuted[j], permuted[i] })
		b := bytes.Join(permuted, nil)
		test(wire, b)
		b[rng.Intn(len(b))] ^= 1 << rng.Intn(8)
		test(wire, b)
		test(wire, b[:rng.Intn(len(b))])
	}
	rc.run(t, "83722501a8ab4754dd82152c0914051d63c7fa44a1263bbe39e27fb5a3605a03")
}

func TestTransportParameterDiagnostics(t *testing.T) {
	// ParseTransportParameters and TransportParameters::ToString from
	// the pinned QUICHE revision, with default values and invalid fields.
	for _, tc := range []struct {
		perspective Perspective
		wire, want  string
	}{
		{IsServer, "", "[Server]"},
		{IsClient, "", "[Client]"},
		{IsServer, "030101", "Invalid transport parameters [Server max_udp_payload_size 1 (Invalid)]"},
		{IsServer, "0a0115", "Invalid transport parameters [Server ack_delay_exponent 21 (Invalid)]"},
		{IsServer, "0b0480004000", "Invalid transport parameters [Server max_ack_delay 16384 (Invalid)]"},
		{IsServer, "0e0101", "Invalid transport parameters [Server active_connection_id_limit 1 (Invalid)]"},
		{IsServer, "01010a0002aabb0301010f000c00", "Invalid transport parameters [Server original_destination_connection_id aabb max_idle_timeout 10 max_udp_payload_size 1 (Invalid) disable_active_migration initial_source_connection_id 0]"},
		{IsServer, "0d29c000020101bb20010db800000000000000000000000101bb0011223344556677889900aabbccddeeff030101", "Invalid transport parameters [Server max_udp_payload_size 1 (Invalid) preferred_address [192.0.2.1:443 [2001:db8::1]:443 connection_id 0 stateless_reset_token 11223344556677889900aabbccddeeff]]"},
		{IsServer, "0d3e00000000000000000000000000000000000000000000000015aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Received invalid preferred_address connection ID [0.0.0.0:0 [::]:0 connection_id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa stateless_reset_token bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb]"},
		{IsServer, "c0000000ff04de1b0101c0000000ff04de1b0101", "Received a second min_ack_delay_us_draft10"},
		{IsServer, "110c0000000100000001513034367128084f524947123456780a0115", "Invalid transport parameters [Server [chosen_version 00000001 other_versions 00000001,Q046] ack_delay_exponent 21 (Invalid) google_connection_options ORIG,12345678]"},
		{IsServer, "110c00000001414243004a4a4a4a", "[Server [chosen_version 00000001 other_versions ABC ,JJJJ]]"},
		{IsServer, "3e21fefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefe030101", "Invalid transport parameters [Server max_udp_payload_size 1 (Invalid) 0x3e=fefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefe...(length 33)]"},
		{IsServer, "712800", "[Server google_connection_options ]"},
		{IsServer, "0d00", "Failed to read preferred_address"},
		{IsClient, "11080000000100000002", "Client chosen version not in other versions"},
		{IsServer, "0e01010f001000", "Invalid transport parameters [Server active_connection_id_limit 1 (Invalid) initial_source_connection_id 0 retry_source_connection_id 0]"},
	} {
		p, err := ParseTransportParameters(tc.perspective, unhex(t, tc.wire))
		var got string
		if err != nil {
			got = err.Error()
		} else {
			got = p.String()
		}
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.wire, got, tc.want)
		}
	}
}

func (p *transportParameters) integer(id transportParameterID) *integerParameter {
	switch id {
	case kMaxIdleTimeout:
		return &p.maxIdleTimeoutMS
	case kMaxPacketSize:
		return &p.maxUDPPayloadSize
	case kInitialMaxData:
		return &p.initialMaxData
	case kInitialMaxStreamDataBidiLocal:
		return &p.initialMaxStreamDataBidiLocal
	case kInitialMaxStreamDataBidiRemote:
		return &p.initialMaxStreamDataBidiRemote
	case kInitialMaxStreamDataUni:
		return &p.initialMaxStreamDataUni
	case kInitialMaxStreamsBidi:
		return &p.initialMaxStreamsBidi
	case kInitialMaxStreamsUni:
		return &p.initialMaxStreamsUni
	case kAckDelayExponent:
		return &p.ackDelayExponent
	case kMaxAckDelay:
		return &p.maxAckDelay
	case kActiveConnectionIDLimit:
		return &p.activeConnectionIDLimit
	case kMaxDatagramFrameSize:
		return &p.maxDatagramFrameSize
	case kInitialRoundTripTime:
		return &p.initialRoundTripTimeUS
	}
	return nil
}

func TestTransportParametersOptionalValues(t *testing.T) {
	base := newTransportParameters(IsServer)
	base.preferredAddress = &preferredAddress{connectionID: "alternate"}
	base.customParameters = parameterMap{0xff01: {1}, 0xff02: nil}
	for _, change := range []func(*transportParameters){
		func(p *transportParameters) { p.preferredAddress = nil },
		func(p *transportParameters) { p.preferredAddress.ipv4Address[3]++ },
		func(p *transportParameters) { p.preferredAddress.ipv4Port++ },
		func(p *transportParameters) { p.preferredAddress.ipv6Address[15]++ },
		func(p *transportParameters) { p.preferredAddress.ipv6Port++ },
		func(p *transportParameters) { p.preferredAddress.connectionID = "different" },
		func(p *transportParameters) { p.preferredAddress.statelessResetToken[15]++ },
		func(p *transportParameters) { p.googleHandshakeMessage = []byte{} },
		func(p *transportParameters) { p.debuggingSNI = []byte{} },
		func(p *transportParameters) { p.googleConnectionOptions = []uint32{} },
		func(p *transportParameters) { p.customParameters[0xff01][0]++ },
		func(p *transportParameters) { delete(p.customParameters, 0xff02) },
		func(p *transportParameters) { delete(p.customParameters, 0xff02); p.customParameters[0xff03] = nil },
	} {
		other := base.Clone().(*transportParameters)
		if !base.Equal(other) || !other.Equal(base) {
			t.Fatal("copy differs")
		}
		change(other)
		if base.Equal(other) || other.Equal(base) {
			t.Fatal("changed parameters compare equal", other)
		}
	}
	other := base.Clone().(*transportParameters)
	other.customParameters[0xff02] = []byte{}
	if !base.Equal(other) || !other.Equal(base) {
		t.Fatal("zero-length parameter values differ")
	}
	base.customParameters, other.customParameters = nil, parameterMap{}
	if !base.Equal(other) || !other.Equal(base) {
		t.Fatal("empty custom parameter maps differ")
	}
}
